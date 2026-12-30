package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"time"
)

// The API workspace-gateway calls for a signed-in user (mTLS, main.go). The gateway says who the user is; the rules in
// policy.go are asked here all the same.

type call struct {
	User string `json:"user"`

	// signing in
	Label           string `json:"label"`
	Region          string `json:"region"`
	StartURL        string `json:"start_url"`
	KeyID           string `json:"key_id"`
	KeySecret       string `json:"key_secret"`
	DisconnectAfter int64  `json:"disconnect_after_s"` // 0: when AWS ends it
	Replaces        string `json:"replaces"`           // sign in to this connection again

	// a started sign-in, or a connection
	Connection string `json:"connection"`
	Code       string `json:"code"`

	// a profile
	Name     string `json:"name"`
	Account  string `json:"account"`
	Role     string `json:"role"`
	Access   string `json:"access"`
	Duration int64  `json:"duration_s"`
}

// role is a permission set and what a profile with it may do.
type role struct {
	Name   string `json:"name"`
	Access string `json:"access"`
}

type reply struct {
	Connection string    `json:"connection,omitempty"`
	URL        string    `json:"url,omitempty"`
	Code       string    `json:"code,omitempty"`
	Pending    bool      `json:"pending,omitempty"`
	Accounts   []account `json:"accounts,omitempty"`
	Roles      []role    `json:"roles,omitempty"`
	Error      string    `json:"error,omitempty"`
}

func (b *broker) manageRoutes() http.Handler {
	mux := http.NewServeMux()
	for path, f := range map[string]func(context.Context, call) (reply, error){
		"/v1/connect/key":          b.connectKey,
		"/v1/connect/sso/start":    b.startSSO,
		"/v1/connect/sso/poll":     b.pollSSO,
		"/v1/connect/login/start":  b.startLogin,
		"/v1/connect/login/finish": b.finishLogin,
		"/v1/accounts":             b.listAccounts,
		"/v1/profiles":             b.addProfile,
	} {
		mux.HandleFunc("POST "+path, func(w http.ResponseWriter, r *http.Request) { b.manage(w, r, f) })
	}
	return mux
}

func (b *broker) manage(w http.ResponseWriter, r *http.Request, f func(context.Context, call) (reply, error)) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	var in call
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&in); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(reply{Error: "bad request"})
		return
	}
	out, err := b.managed(r.Context(), in, f)
	var no denied
	switch {
	case errors.As(err, &no):
		slog.Info("refused", "user", in.User, "path", r.URL.Path, "why", string(no))
		w.WriteHeader(http.StatusUnprocessableEntity)
		out = reply{Error: string(no)}
	case errors.Is(err, errEnded):
		w.WriteHeader(http.StatusUnprocessableEntity)
		out = reply{Error: "AWS did not accept that, or the sign-in has ended; sign in again"}
	case errors.Is(err, errNotFound):
		w.WriteHeader(http.StatusUnprocessableEntity)
		out = reply{Error: "that sign-in is no longer there; start again"}
	case err != nil:
		slog.Error("request", "user", in.User, "path", r.URL.Path, "err", err)
		w.WriteHeader(http.StatusBadGateway)
		out = reply{Error: "AWS could not be reached; try again"}
	default:
		slog.Info("ok", "user", in.User, "path", r.URL.Path)
	}
	_ = json.NewEncoder(w).Encode(out)
}

func (b *broker) managed(ctx context.Context, in call, f func(context.Context, call) (reply, error)) (reply, error) {
	u, _, err := b.store.person(ctx, in.User)
	if err != nil {
		return reply{}, err
	}
	if err := b.rules.mayUseAWS(u, b.now()); err != nil {
		return reply{}, err
	}
	return f(ctx, in)
}

// ---- Signing in

// newConnection checks what every kind of sign-in has. Signing in again keeps the connection's name, region and profiles.
func (b *broker) newConnection(ctx context.Context, in call, kind string) (connection, error) {
	c := connection{ID: rand.Text(), User: in.User, Kind: kind, Label: strings.TrimSpace(in.Label), Status: statusPending,
		Region: strings.TrimSpace(in.Region)}
	if in.Replaces != "" {
		old, err := b.store.connection(ctx, in.User, in.Replaces)
		if err != nil {
			return c, err
		}
		if old.Kind != kind {
			return c, deny("%q is another kind of sign-in", old.Label)
		}
		c.Label, c.Region, c.Identity, c.Account = old.Label, old.Region, old.Identity, old.Account
	}
	after := time.Duration(in.DisconnectAfter) * time.Second
	switch {
	case !labelText.MatchString(c.Label):
		return c, deny("give the sign-in a name of up to 64 characters")
	case !regionName.MatchString(c.Region):
		return c, deny("%q is not an AWS region, such as us-east-1", c.Region)
	case after < 0 || after > 366*24*time.Hour || after != 0 && after < time.Hour:
		return c, deny("a sign-in ends after an hour at least and a year at most")
	}
	c.secret.Replaces, c.secret.DisconnectAfter = in.Replaces, after
	return c, nil
}

// identify fills in who the credentials belong to, and refuses the root user and, when signing in again, another account.
func (b *broker) identify(ctx context.Context, c *connection, creds awsCreds) error {
	arn, acct, err := b.aws.whoami(ctx, c.Region, creds)
	if err != nil {
		return err
	}
	if err := mayUseIdentity(arn); err != nil {
		return err
	}
	if c.secret.Replaces != "" && c.Account != acct {
		return deny("that is AWS account %s, but %q is account %s; add it as a new sign-in", acct, c.Label, c.Account)
	}
	c.Identity, c.Account = arn, acct
	return nil
}

func (b *broker) connectKey(ctx context.Context, in call) (reply, error) {
	c, err := b.newConnection(ctx, in, kindKey)
	if err != nil {
		return reply{}, err
	}
	replaces, after := c.secret.Replaces, c.secret.DisconnectAfter
	c.secret = secret{KeyID: strings.TrimSpace(in.KeyID), KeySecret: strings.TrimSpace(in.KeySecret), Replaces: replaces, DisconnectAfter: after}
	if !accessKeyID.MatchString(c.secret.KeyID) {
		return reply{}, deny("the access key ID of an IAM user starts with AKIA and has 20 characters")
	}
	if !secretKey.MatchString(c.secret.KeySecret) {
		return reply{}, deny("the secret access key has 40 characters")
	}
	if err := b.identify(ctx, &c, c.secret.key()); err != nil {
		return reply{}, err
	}
	if err := b.store.add(ctx, c); err != nil {
		return reply{}, err
	}
	id, err := b.store.finish(ctx, c)
	return reply{Connection: id}, err
}

func (b *broker) startSSO(ctx context.Context, in call) (reply, error) {
	c, err := b.newConnection(ctx, in, kindSSO)
	if err != nil {
		return reply{}, err
	}
	if c.secret.Replaces == "" {
		page, _, _ := strings.Cut(strings.TrimSpace(in.StartURL), "#") // the portal's own address ends in #/
		c.Identity = strings.TrimSuffix(page, "/")
	}
	if !startURL.MatchString(c.Identity) {
		return reply{}, deny("the start URL looks like https://d-1234567890.awsapps.com/start")
	}
	s, link, err := b.aws.startSSO(ctx, c.Region, c.Identity)
	if err != nil {
		return reply{}, err
	}
	s.Replaces, s.DisconnectAfter = c.secret.Replaces, c.secret.DisconnectAfter
	c.secret = s
	return reply{Connection: c.ID, URL: link.URL, Code: link.Code}, b.store.add(ctx, c)
}

// pending is the user's own unfinished sign-in.
func (b *broker) pending(ctx context.Context, in call, kind string) (connection, error) {
	c, err := b.store.connection(ctx, in.User, in.Connection)
	if err == nil && (c.Status != statusPending || c.Kind != kind) {
		err = errNotFound
	}
	return c, err
}

func (b *broker) pollSSO(ctx context.Context, in call) (reply, error) {
	defer b.refreshing.lock(in.Connection)()
	c, err := b.pending(ctx, in, kindSSO)
	if err != nil {
		return reply{}, err
	}
	c.secret, err = b.aws.pollSSO(ctx, c.Region, c.secret, b.now())
	if errors.Is(err, errPending) {
		return reply{Connection: c.ID, Pending: true}, nil
	}
	if err != nil {
		return reply{}, err
	}
	id, err := b.store.finish(ctx, c)
	return reply{Connection: id}, err
}

func (b *broker) startLogin(ctx context.Context, in call) (reply, error) {
	c, err := b.newConnection(ctx, in, kindLogin)
	if err != nil {
		return reply{}, err
	}
	s, link, err := b.aws.startLogin(ctx, c.Region)
	if err != nil {
		return reply{}, err
	}
	s.Replaces, s.DisconnectAfter = c.secret.Replaces, c.secret.DisconnectAfter
	c.secret = s
	return reply{Connection: c.ID, URL: link}, b.store.add(ctx, c)
}

func (b *broker) finishLogin(ctx context.Context, in call) (reply, error) {
	defer b.refreshing.lock(in.Connection)()
	c, err := b.pending(ctx, in, kindLogin)
	if err != nil {
		return reply{}, err
	}
	code, err := loginCode(in.Code, c.secret.State)
	if err != nil {
		return reply{}, err
	}
	if c.secret, err = b.aws.finishLogin(ctx, c.Region, c.secret, code, b.now()); err != nil {
		return reply{}, err
	}
	if err := b.identify(ctx, &c, *c.secret.Creds); err != nil {
		return reply{}, err
	}
	id, err := b.store.finish(ctx, c)
	return reply{Connection: id}, err
}

// ---- Profiles

// working is a finished sign-in of the user's with a token that works.
func (b *broker) working(ctx context.Context, in call) (connection, error) {
	c, err := b.store.connection(ctx, in.User, in.Connection)
	if err != nil {
		return c, err
	}
	if err := mayUseConnection(c, b.now()); err != nil {
		return c, err
	}
	return b.fresh(ctx, c)
}

// listAccounts is what an Identity Center sign-in reaches: its accounts, or one account's roles. Only allowed accounts.
func (b *broker) listAccounts(ctx context.Context, in call) (reply, error) {
	c, err := b.working(ctx, in)
	if err != nil {
		return reply{}, err
	}
	if c.Kind != kindSSO {
		return reply{}, deny("only IAM Identity Center has a list of accounts")
	}
	out := reply{Connection: c.ID}
	if in.Account != "" {
		if err := b.rules.mayUseAccount(in.Account); err != nil {
			return reply{}, err
		}
		var names []string
		names, err = b.aws.ssoRoles(ctx, c.Region, c.secret.AccessToken, in.Account)
		for _, n := range names {
			access, _ := b.rules.accessOf(c.Kind, n, accessRead) // never refused for Identity Center
			out.Roles = append(out.Roles, role{n, access})
		}
	} else {
		out.Accounts, err = b.aws.ssoAccounts(ctx, c.Region, c.secret.AccessToken)
		out.Accounts = slices.DeleteFunc(out.Accounts, func(a account) bool { return b.rules.mayUseAccount(a.ID) != nil })
	}
	if errors.Is(err, errEnded) {
		b.end(c)
	}
	return out, err
}

// addProfile checks a profile and stores it. It is on for no workspace yet: the user does that in the gateway.
func (b *broker) addProfile(ctx context.Context, in call) (reply, error) {
	c, err := b.store.connection(ctx, in.User, in.Connection)
	if err != nil {
		return reply{}, err
	}
	if err := mayUseConnection(c, b.now()); err != nil {
		return reply{}, err
	}
	p := profile{Name: strings.TrimSpace(in.Name), Connection: c.ID, Account: in.Account, Role: strings.TrimSpace(in.Role),
		Region: strings.TrimSpace(in.Region), Duration: time.Duration(in.Duration) * time.Second}
	if p.Region == "" {
		p.Region = c.Region
	}
	switch {
	case !profileName.MatchString(p.Name):
		return reply{}, deny("a profile name has up to 32 lowercase letters, digits, hyphens and underscores")
	case !regionName.MatchString(p.Region):
		return reply{}, deny("%q is not an AWS region, such as us-east-1", p.Region)
	case c.Kind == kindSSO && !ssoRole.MatchString(p.Role):
		return reply{}, deny("choose a permission set")
	case c.Kind != kindSSO && p.Role == "":
		p.Account = c.Account
	case c.Kind != kindSSO:
		m := roleARN.FindStringSubmatch(p.Role)
		if m == nil {
			return reply{}, deny("a role looks like arn:aws:iam::123456789012:role/name")
		}
		p.Account = m[2]
	}
	if err := b.rules.mayUseAccount(p.Account); err != nil {
		return reply{}, err
	}
	if err := mayChooseTTL(c.Kind, p.Role, p.Duration); err != nil {
		return reply{}, err
	}
	if p.Access, err = b.rules.accessOf(c.Kind, p.Role, in.Access); err != nil {
		return reply{}, err
	}
	// Ask AWS once now, so a wrong role fails here and not in a terminal later.
	if _, err := b.mint(ctx, request{profile: p, conn: c}); err != nil {
		return reply{}, err
	}
	return reply{Connection: c.ID}, b.store.addProfile(ctx, in.User, p)
}
