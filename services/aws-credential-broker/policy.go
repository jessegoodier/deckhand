package main

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Who gets AWS credentials, and which. Every rule is here, does no I/O, and refuses what it does not recognise.
// broker.go and connect.go only look things up and ask these functions.

// The ways to sign in to AWS (aws_connections.kind).
const (
	kindSSO   = "sso"   // IAM Identity Center
	kindLogin = "login" // `aws login`: the AWS console sign-in
	kindKey   = "key"   // an IAM user's access key
)

// What a profile may do (aws_profiles.access).
const (
	accessRead  = "read"
	accessWrite = "write"
)

// AWS's own limits on temporary credentials.
const (
	minTTL       = 15 * time.Minute // STS issues nothing shorter
	maxKeyTTL    = 36 * time.Hour   // GetSessionToken and GetFederationToken for an IAM user
	maxRoleTTL   = 12 * time.Hour   // AssumeRole, if the role's own maximum allows it
	maxChainTTL  = time.Hour        // AssumeRole with credentials that are temporary themselves
	pendingFor   = 15 * time.Minute // how long a started sign-in may take
	maxConns     = 10               // per user
	maxPending   = 5                // per user, started and not finished
	maxProfiles  = 30               // per user
	anyAccount   = "*"
	readOnlyRule = "ReadOnlyAccess" // the AWS managed policy that makes a profile read-only
)

// denied is a refusal whose text the user sees.
type denied string

func (d denied) Error() string { return string(d) }

func deny(format string, a ...any) error { return denied(fmt.Sprintf(format, a...)) }

// policy is what the operator allows (the chart's values).
type policy struct {
	groups        []string      // SSO groups that may use AWS. Being an admin is not enough.
	accounts      []string      // AWS account ids profiles may be in; "*" is any
	readOnlyRoles []string      // Identity Center permission sets that only read
	ssoFresh      time.Duration // stop issuing this long after the user's last SSO visit
}

// check refuses a configuration that would be open by accident.
func (p policy) check() error {
	if len(p.groups) == 0 {
		return errors.New("no groups: name the SSO groups that may use AWS")
	}
	if len(p.accounts) == 0 {
		return errors.New(`no allowed accounts: list AWS account ids, or "*" for any`)
	}
	for _, a := range p.accounts {
		if a != anyAccount && !accountID.MatchString(a) {
			return fmt.Errorf("allowed account %q is not a 12-digit AWS account id", a)
		}
	}
	if p.ssoFresh <= 0 {
		return errors.New("the SSO freshness limit must be positive")
	}
	return nil
}

// person is a user as the gateway last saw them at SSO.
type person struct {
	groups  []string
	ssoSeen time.Time // zero: never
}

// mayUseAWS: the user must be in an allowed group and have signed in with SSO recently, so that someone who left the
// company, or the group, stops getting credentials.
func (p policy) mayUseAWS(u person, now time.Time) error {
	inGroup := slices.ContainsFunc(u.groups, func(g string) bool { return g != "" && slices.Contains(p.groups, g) })
	if !inGroup {
		return deny("you are not in a group that may use AWS; ask an admin")
	}
	if u.ssoSeen.IsZero() || now.Sub(u.ssoSeen) > p.ssoFresh {
		return deny("your sign-in is more than %s old; open deckhand in a browser, then try again", hours(p.ssoFresh))
	}
	return nil
}

// mayUseAccount: only the accounts the operator listed.
func (p policy) mayUseAccount(account string) error {
	if !accountID.MatchString(account) {
		return deny("%q is not an AWS account id", account)
	}
	if !slices.Contains(p.accounts, anyAccount) && !slices.Contains(p.accounts, account) {
		return deny("AWS account %s is not one that deckhand may use; ask an admin", account)
	}
	return nil
}

// mayUseConnection: a finished sign-in that has not reached the end the user set.
func mayUseConnection(c connection, now time.Time) error {
	if !c.DisconnectAt.IsZero() && !now.Before(c.DisconnectAt) {
		return deny("the AWS sign-in %q reached the end you set for it; %s", c.Label, signInAgain)
	}
	if c.Status != statusOK {
		return deny("the AWS sign-in %q has ended; %s", c.Label, signInAgain)
	}
	return nil
}

const signInAgain = "sign in again at /deckhand/settings/aws"

// mayUseIdentity refuses an account's root user: it can do anything, and no policy limits it.
func mayUseIdentity(arn string) error {
	m := identityARN.FindStringSubmatch(arn)
	if m == nil {
		return deny("AWS did not say who this is")
	}
	if m[3] == "root" {
		return deny("this is the root user of AWS account %s; sign in as an IAM user or a role", m[2])
	}
	return nil
}

// accessOf is what a profile of this kind and role may do. asked is the user's choice, which counts only where deckhand
// can enforce it; everything it cannot hold to reading is called write, so the user has to agree to it.
//
//	sign-in           read-only                                    write
//	Identity Center   permission sets the operator says only read  every other permission set
//	aws login         a role, limited by a session policy          a role, or the signed-in identity itself
//	access key        a role or the key, limited likewise          a role, or the key itself
func (p policy) accessOf(kind, role, asked string) (string, error) {
	if asked != accessRead && asked != accessWrite {
		return "", deny("choose read-only or write access")
	}
	switch {
	case kind == kindSSO && slices.Contains(p.readOnlyRoles, role):
		return accessRead, nil
	case kind == kindSSO:
		return accessWrite, nil
	case kind == kindLogin && role == "" && asked == accessRead:
		return "", deny("AWS cannot limit this sign-in itself to reading; name a role to assume, or choose write access")
	case kind == kindLogin, kind == kindKey:
		return asked, nil
	}
	return "", deny("unknown kind of sign-in")
}

// maxTTL is the longest AWS issues credentials for. 0: AWS decides, and nobody can ask for less.
func maxTTL(kind, role string) time.Duration {
	switch {
	case kind == kindKey && role == "":
		return maxKeyTTL
	case kind == kindKey:
		return maxRoleTTL
	case kind == kindLogin && role != "":
		return maxChainTTL
	}
	return 0
}

// ttl is how long to ask AWS for: the longest it allows, less if the user chose less or their sign-in ends sooner.
func ttl(limit, chosen time.Duration, disconnectAt, now time.Time) time.Duration {
	d := limit
	if chosen > 0 {
		d = min(d, chosen)
	}
	if !disconnectAt.IsZero() {
		d = min(d, disconnectAt.Sub(now))
	}
	return max(d.Truncate(time.Second), minTTL)
}

// mayChooseTTL checks a duration the user chose for a profile.
func mayChooseTTL(kind, role string, chosen time.Duration) error {
	limit := maxTTL(kind, role)
	switch {
	case chosen == 0:
		return nil
	case limit == 0:
		return deny("AWS sets how long credentials from this sign-in last")
	case chosen < minTTL || chosen > limit:
		return deny("credentials for this profile last between 15 minutes and %s", hours(limit))
	}
	return nil
}

// Bedrock calls go through a tagged application inference profile (AGENTS.md), never straight from a workspace. A role's
// credentials carry this. It cannot be put on Identity Center or aws login credentials: their own policies must say it.
const denyBedrock = `{"Effect":"Deny","Action":["bedrock:InvokeModel*","bedrock:Converse*","bedrock-mantle:*"],"Resource":"*"}`

// sessionPolicy limits temporary credentials to at most what their role or user may do. A read profile also gets the
// managed policy ReadOnlyAccess, which is then all that is allowed.
func sessionPolicy(access string) (inline string, managed []string) {
	if access == accessWrite {
		return `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"},` + denyBedrock + `]}`, nil
	}
	return `{"Version":"2012-10-17","Statement":[` + denyBedrock + `]}`, []string{readOnlyRule}
}

// What users type, checked before it is stored or sent.
var (
	accountID   = regexp.MustCompile(`^[0-9]{12}$`)
	regionName  = regexp.MustCompile(`^[a-z]{2}(-[a-z]{2,12}){1,3}-[0-9]{1,2}$`) // also a host name part
	profileName = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)               // also an INI section and a URL path
	accessKeyID = regexp.MustCompile(`^AKIA[A-Z2-7]{16}$`)                       // long-term; ASIA ones are temporary
	secretKey   = regexp.MustCompile(`^[A-Za-z0-9/+=]{40}$`)
	roleARN     = regexp.MustCompile(`^arn:(aws[a-z-]*):iam::([0-9]{12}):role/[A-Za-z0-9+=,.@_/-]{1,512}$`)
	ssoRole     = regexp.MustCompile(`^[A-Za-z0-9+=,.@_-]{1,32}$`)
	identityARN = regexp.MustCompile(`^arn:(aws[a-z-]*):(?:iam|sts)::([0-9]{12}):([^\s]{1,512})$`)
	startURL    = regexp.MustCompile(`^https://[a-z0-9.-]{1,253}(/[A-Za-z0-9._/-]*)?$`)
	labelText   = regexp.MustCompile(`^[^\x00-\x1f\x7f]{1,64}$`)
)

func hours(d time.Duration) string {
	if d%time.Hour == 0 {
		return fmt.Sprintf("%d hours", d/time.Hour)
	}
	return strings.TrimSuffix(d.String(), "0s")
}
