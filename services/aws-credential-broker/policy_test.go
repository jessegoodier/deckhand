package main

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

var (
	t0    = time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
	rules = policy{groups: []string{"aws_users"}, accounts: []string{"111122223333"}, readOnlyRoles: []string{"ReadOnlyAccess"}, ssoFresh: 24 * time.Hour}
)

func TestPolicyCheck(t *testing.T) {
	if err := rules.check(); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*policy){
		"no groups":    func(p *policy) { p.groups = nil },
		"no accounts":  func(p *policy) { p.accounts = nil },
		"bad account":  func(p *policy) { p.accounts = []string{"1234"} },
		"no freshness": func(p *policy) { p.ssoFresh = 0 },
	} {
		p := rules
		change(&p)
		if p.check() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestMayUseAWS(t *testing.T) {
	for name, c := range map[string]struct {
		u  person
		ok bool
	}{
		"in the group":                {person{[]string{"everyone", "aws_users"}, t0.Add(-time.Hour)}, true},
		"signed in just under a day":  {person{[]string{"aws_users"}, t0.Add(-24 * time.Hour)}, true},
		"signed in over a day ago":    {person{[]string{"aws_users"}, t0.Add(-24*time.Hour - time.Second)}, false},
		"never signed in":             {person{[]string{"aws_users"}, time.Time{}}, false},
		"not in the group":            {person{[]string{"everyone"}, t0}, false},
		"an admin, not in the group":  {person{[]string{"deckhand_admins"}, t0}, false},
		"no groups":                   {person{nil, t0}, false},
		"an empty group name":         {person{[]string{""}, t0}, false},
		"a group whose name contains": {person{[]string{"aws_users2"}, t0}, false},
	} {
		if err := rules.mayUseAWS(c.u, t0); (err == nil) != c.ok {
			t.Errorf("%s: %v, want ok %v", name, err, c.ok)
		}
	}
	open := rules
	open.groups = []string{""}
	if open.mayUseAWS(person{[]string{""}, t0}, t0) == nil {
		t.Error("an empty group let everyone in")
	}
}

func TestMayUseAccount(t *testing.T) {
	for a, ok := range map[string]bool{"111122223333": true, "444455556666": false, "": false, "*": false, "11112222333": false} {
		if err := rules.mayUseAccount(a); (err == nil) != ok {
			t.Errorf("%q: %v", a, err)
		}
	}
	p := policy{accounts: []string{"*"}}
	if p.mayUseAccount("444455556666") != nil || p.mayUseAccount("x") == nil {
		t.Error(`"*" is any account, but only an account`)
	}
	if (policy{}).mayUseAccount("111122223333") == nil {
		t.Error("no list must allow nothing")
	}
}

func TestMayUseConnection(t *testing.T) {
	for name, c := range map[string]struct {
		c  connection
		ok bool
	}{
		"working":              {connection{Status: statusOK}, true},
		"before its end":       {connection{Status: statusOK, DisconnectAt: t0.Add(time.Second)}, true},
		"at its end":           {connection{Status: statusOK, DisconnectAt: t0}, false},
		"not finished":         {connection{Status: statusPending}, false},
		"ended":                {connection{Status: statusReauth}, false},
		"with no known status": {connection{}, false},
	} {
		if err := mayUseConnection(c.c, t0); (err == nil) != c.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestMayUseIdentity(t *testing.T) {
	for arn, ok := range map[string]bool{
		"arn:aws:iam::111122223333:user/jane":                  true,
		"arn:aws:iam::111122223333:user/root":                  true, // a user of that name is not the root user
		"arn:aws:sts::111122223333:assumed-role/dev/jane":      true,
		"arn:aws-us-gov:sts::111122223333:assumed-role/d/jane": true,
		"arn:aws:iam::111122223333:root":                       false,
		"arn:aws-us-gov:iam::111122223333:root":                false,
		"":                                                     false,
		"nonsense":                                             false,
	} {
		if err := mayUseIdentity(arn); (err == nil) != ok {
			t.Errorf("%q: %v", arn, err)
		}
	}
}

func TestAccessOf(t *testing.T) {
	for _, c := range []struct{ kind, role, asked, want string }{ // want "": refused
		{kindSSO, "ReadOnlyAccess", accessRead, accessRead},
		{kindSSO, "ReadOnlyAccess", accessWrite, accessRead},
		{kindSSO, "AdministratorAccess", accessRead, accessWrite}, // called what it is, whatever was asked
		{kindSSO, "readonlyaccess", accessRead, accessWrite},
		{kindSSO, "", accessRead, accessWrite},
		{kindLogin, "", accessRead, ""},
		{kindLogin, "", accessWrite, accessWrite},
		{kindLogin, "arn", accessRead, accessRead},
		{kindLogin, "arn", accessWrite, accessWrite},
		{kindKey, "", accessRead, accessRead},
		{kindKey, "", accessWrite, accessWrite},
		{kindKey, "arn", accessRead, accessRead},
		{kindKey, "", "", ""},
		{kindKey, "", "admin", ""},
		{"other", "", accessRead, ""},
	} {
		if got, err := rules.accessOf(c.kind, c.role, c.asked); got != c.want || (err != nil) != (c.want == "") {
			t.Errorf("%s %q asked %q: %q, %v; want %q", c.kind, c.role, c.asked, got, err, c.want)
		}
	}
}

func TestTTL(t *testing.T) {
	for name, c := range map[string]struct {
		limit, chosen time.Duration
		end           time.Time
		want          time.Duration
	}{
		"the longest by default":           {maxKeyTTL, 0, time.Time{}, 36 * time.Hour},
		"less if the user chose less":      {maxKeyTTL, 4 * time.Hour, time.Time{}, 4 * time.Hour},
		"never more than AWS allows":       {maxChainTTL, 4 * time.Hour, time.Time{}, time.Hour},
		"not beyond the sign-in's end":     {maxKeyTTL, 4 * time.Hour, t0.Add(time.Hour), time.Hour},
		"AWS's minimum, just before it":    {maxKeyTTL, 0, t0.Add(time.Minute), 15 * time.Minute},
		"an end further away than allowed": {maxRoleTTL, 0, t0.Add(100 * time.Hour), 12 * time.Hour},
	} {
		if got := ttl(c.limit, c.chosen, c.end, t0); got != c.want {
			t.Errorf("%s: %s, want %s", name, got, c.want)
		}
	}
	for _, c := range []struct {
		kind, role string
		chosen     time.Duration
		ok         bool
	}{
		{kindKey, "", 0, true}, {kindKey, "", 36 * time.Hour, true}, {kindKey, "", 37 * time.Hour, false},
		{kindKey, "", 15 * time.Minute, true}, {kindKey, "", 14 * time.Minute, false}, {kindKey, "", -time.Hour, false},
		{kindKey, "arn", 12 * time.Hour, true}, {kindKey, "arn", 13 * time.Hour, false},
		{kindLogin, "arn", time.Hour, true}, {kindLogin, "arn", 2 * time.Hour, false},
		{kindLogin, "", 0, true}, {kindLogin, "", time.Hour, false},
		{kindSSO, "x", 0, true}, {kindSSO, "x", time.Hour, false},
	} {
		if err := mayChooseTTL(c.kind, c.role, c.chosen); (err == nil) != c.ok {
			t.Errorf("%s %q %s: %v", c.kind, c.role, c.chosen, err)
		}
	}
}

// A session policy allows nothing it does not name, so a read profile must not carry the "allow all" of a write one.
func TestSessionPolicy(t *testing.T) {
	type doc struct{ Statement []struct{ Effect string } }
	for access, want := range map[string]struct{ effects, managed string }{
		accessRead:  {"Deny", "ReadOnlyAccess"},
		accessWrite: {"Allow Deny", ""},
		"":          {"Deny", "ReadOnlyAccess"},
	} {
		inline, managed := sessionPolicy(access)
		var d doc
		if err := json.Unmarshal([]byte(inline), &d); err != nil {
			t.Fatal(err)
		}
		var effects []string
		for _, s := range d.Statement {
			effects = append(effects, s.Effect)
		}
		if strings.Join(effects, " ") != want.effects || strings.Join(managed, " ") != want.managed || !strings.Contains(inline, "bedrock:InvokeModel*") {
			t.Errorf("%q: %s with %v", access, inline, managed)
		}
	}
}

func TestInputs(t *testing.T) {
	for _, c := range []struct {
		re  interface{ MatchString(string) bool }
		in  string
		ok  bool
		why string
	}{
		{regionName, "us-east-1", true, ""}, {regionName, "us-gov-west-1", true, ""}, {regionName, "ap-southeast-2", true, ""},
		{regionName, "us-east-1.evil.example/", false, "becomes part of a host name"}, {regionName, "", false, ""}, {regionName, "us-east-1\n", false, ""},
		{profileName, "default", true, ""}, {profileName, "prod-read_1", true, ""},
		{profileName, "a]\n[b", false, "becomes an INI section"}, {profileName, "../x", false, ""}, {profileName, "-x", false, ""}, {profileName, "A", false, ""},
		{accessKeyID, "AKIAIOSFODNN7EXAMPLE", true, ""}, {accessKeyID, "ASIAIOSFODNN7EXAMPLE", false, "temporary"},
		{roleARN, "arn:aws:iam::111122223333:role/path/to-role", true, ""}, {roleARN, "arn:aws:iam::111122223333:user/jane", false, ""},
		{startURL, "https://d-1234567890.awsapps.com/start", true, ""}, {startURL, "http://d-1.awsapps.com/start", false, ""}, {startURL, "javascript:alert(1)", false, ""},
	} {
		if c.re.MatchString(c.in) != c.ok {
			t.Errorf("%q: want %v %s", c.in, c.ok, c.why)
		}
	}
}
