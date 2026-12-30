package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"aws-credential-broker/internal/fakeaws"

	"shared/db"
	"shared/db/dbtest"
	"shared/sealed"
)

// fakeAuth takes the bearer token as <atespace>/<actor>.
type fakeAuth struct{}

func (fakeAuth) verify(_ context.Context, raw string) (identity, error) {
	space, actor, ok := strings.Cut(raw, "/")
	if !ok {
		return identity{}, errors.New("no token")
	}
	return identity{User: strings.TrimPrefix(space, "acme-u-"), Atespace: space, Actor: actor}, nil
}

type rig struct {
	t    *testing.T
	b    *broker
	db   *pgxpool.Pool
	aws  *fakeaws.AWS
	mu   sync.Mutex
	skew time.Duration
}

// newRig is a broker on a fresh database and a fake AWS, with jane, who has a main workspace and one named lab.
func newRig(t *testing.T) *rig {
	t.Helper()
	r := &rig{t: t, db: dbtest.New(t), aws: &fakeaws.AWS{}}
	own := dbtest.As(t, r.db, func(login string) db.Roles { return db.Roles{AWS: login} })
	srv := httptest.NewServer(r.aws)
	t.Cleanup(srv.Close)
	box, err := sealed.New("k1:" + base64.StdEncoding.EncodeToString(make([]byte, 32)))
	if err != nil {
		t.Fatal(err)
	}
	now := func() time.Time { r.mu.Lock(); defer r.mu.Unlock(); return time.Now().Add(r.skew) }
	p := rules
	p.accounts = []string{fakeaws.Account}
	r.b = &broker{auth: fakeAuth{}, rules: p, now: now, store: &store{db: own, box: box, now: now},
		aws: &awsAPI{endpoint: srv.URL, client: srv.Client()}}
	for _, u := range []string{"jane", "bob"} {
		dbtest.Exec(t, r.db, `INSERT INTO users (id, email, sso_groups, sso_seen) VALUES ($1, $1 || '@example.org', 'everyone,aws_users', now())`, u)
		dbtest.Exec(t, r.db, `INSERT INTO workspaces (user_id, atespace, actor, status, persona, orchestrator) VALUES ($1, 'acme-u-' || $1, 'workspace', 'ready', 'base', 't3')`, u)
	}
	dbtest.Exec(t, r.db, `INSERT INTO workspaces (user_id, name, atespace, actor, status, persona, orchestrator) VALUES ('jane', 'lab', 'acme-u-jane', 'lab', 'ready', 'base', 't3')`)
	return r
}

// later moves the broker's clock. sso_seen moves along, unless a test says otherwise.
func (r *rig) later(d time.Duration) {
	r.mu.Lock()
	r.skew += d
	r.mu.Unlock()
	dbtest.Exec(r.t, r.db, `UPDATE users SET sso_seen = $1`, r.b.now())
}

func (r *rig) manage(path string, in call) (reply, int) {
	r.t.Helper()
	if in.User == "" {
		in.User = "jane"
	}
	body, _ := json.Marshal(in)
	w := httptest.NewRecorder()
	r.b.manageRoutes().ServeHTTP(w, httptest.NewRequest(http.MethodPost, path, bytes.NewReader(body)))
	var out reply
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		r.t.Fatalf("%s: %d %s", path, w.Code, w.Body)
	}
	return out, w.Code
}

func (r *rig) must(path string, in call) reply {
	r.t.Helper()
	out, code := r.manage(path, in)
	if code != http.StatusOK {
		r.t.Fatalf("%s: %d %s", path, code, out.Error)
	}
	return out
}

func (r *rig) refused(path string, in call, why string) {
	r.t.Helper()
	out, code := r.manage(path, in)
	if code != http.StatusUnprocessableEntity || !strings.Contains(out.Error, why) {
		r.t.Errorf("%s: %d %q, want a refusal with %q", path, code, out.Error, why)
	}
}

// get asks for credentials as an actor does.
func (r *rig) get(token, profile string) (string, int) {
	r.t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/credentials/"+profile, nil)
	req.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	r.b.routes().ServeHTTP(w, req)
	return w.Body.String(), w.Code
}

func (r *rig) on(workspace, profile string) {
	r.t.Helper()
	dbtest.Exec(r.t, r.db, `INSERT INTO aws_workspace_profiles VALUES ('jane', $1, $2)`, workspace, profile)
}

func (r *rig) key() string {
	r.t.Helper()
	return r.must("/v1/connect/key", call{Label: "dev", Region: "us-east-1", KeyID: fakeaws.KeyID, KeySecret: fakeaws.Secret}).Connection
}

func (r *rig) login() string {
	r.t.Helper()
	out := r.must("/v1/connect/login/start", call{Label: "console", Region: "us-east-1"})
	u, err := url.Parse(out.URL)
	if err != nil {
		r.t.Fatal(err)
	}
	r.aws.Authorize(u.Query().Get("code_challenge"))
	return r.must("/v1/connect/login/finish", call{Connection: out.Connection, Code: fakeaws.Pasted(u.Query().Get("state"), fakeaws.Code)}).Connection
}

func (r *rig) sso() string {
	r.t.Helper()
	out := r.must("/v1/connect/sso/start", call{Label: "work", Region: "us-east-1", StartURL: "https://d-1234567890.awsapps.com/start/#/"})
	r.aws.With(func(a *fakeaws.AWS) { a.Approved = true })
	return r.must("/v1/connect/sso/poll", call{Connection: out.Connection}).Connection
}

const main_, lab = "acme-u-jane/workspace", "acme-u-jane/lab"

func TestKey(t *testing.T) {
	r := newRig(t)
	id := r.key()
	if s := dbtest.Get[string](t, r.db, `SELECT encode(ciphertext, 'escape') FROM aws_connections`); strings.Contains(s, "EXAMPLE") {
		t.Fatal("the key is stored in the clear")
	}
	r.must("/v1/profiles", call{Connection: id, Name: "default", Access: "read"})
	if last := r.aws.Last("GetFederationToken"); !strings.Contains(last, "duration=129600") || !strings.Contains(last, "policy/ReadOnlyAccess") || strings.Contains(last, `"Allow"`) {
		t.Errorf("read-only credentials asked for as %s", last)
	}

	// Off until the user turns it on, and then only for that workspace of that user.
	if body, code := r.get(main_, "default"); code != http.StatusForbidden || !strings.Contains(body, "not on for this workspace") {
		t.Errorf("a profile that is off: %d %s", code, body)
	}
	r.on("", "default")
	body, code := r.get(main_, "default")
	var c struct {
		Version                                                int
		AccessKeyId, SecretAccessKey, SessionToken, Expiration string //nolint:revive // the CLI's names
	}
	if err := json.Unmarshal([]byte(body), &c); err != nil || code != 200 || c.Version != 1 || !strings.HasPrefix(c.AccessKeyId, "ASIA") || c.SessionToken == "" || c.Expiration == "" {
		t.Fatalf("%d %s", code, body)
	}
	if strings.Contains(body, fakeaws.Secret) || strings.Contains(body, fakeaws.KeyID) {
		t.Fatal("the long-term key reached a workspace")
	}
	for _, who := range []string{lab, "acme-u-bob/workspace", "acme-u-jane/other"} {
		if _, code := r.get(who, "default"); code != http.StatusForbidden {
			t.Errorf("%s: %d", who, code)
		}
	}
	if _, code := r.get("", "default"); code != http.StatusUnauthorized {
		t.Errorf("no token: %d", code)
	}

	// The second time comes from memory; the log has one line for each time credentials were made.
	n := r.aws.Count("GetFederationToken")
	r.get(main_, "default")
	if got := r.aws.Count("GetFederationToken"); got != n {
		t.Errorf("not cached: %d calls, then %d", n, got)
	}
	if d := dbtest.Get[string](t, r.db, `SELECT detail FROM requests WHERE action = 'aws-credentials' AND user_id = 'jane'`); !strings.Contains(d, "default in main: 111122223333") {
		t.Errorf("request log: %s", d)
	}

	// Everything that must stop a user's credentials does, cached or not.
	for name, sql := range map[string][2]string{
		"left the group": {`UPDATE users SET sso_groups = 'everyone'`, `UPDATE users SET sso_groups = 'aws_users'`},
		"stale SSO":      {`UPDATE users SET sso_seen = now() - interval '25 hours'`, `UPDATE users SET sso_seen = now()`},
		"disconnected":   {`UPDATE aws_connections SET disconnect_at = now()`, `UPDATE aws_connections SET disconnect_at = NULL`},
		"needs sign-in":  {`UPDATE aws_connections SET status = 'reauth'`, `UPDATE aws_connections SET status = 'ok'`},
		"another account": {`UPDATE aws_profiles SET account = '444455556666'`,
			`UPDATE aws_profiles SET account = '111122223333'`},
		"turned off": {`DELETE FROM aws_workspace_profiles`, `INSERT INTO aws_workspace_profiles VALUES ('jane', '', 'default')`},
	} {
		dbtest.Exec(t, r.db, sql[0])
		if _, code := r.get(main_, "default"); code != http.StatusForbidden {
			t.Errorf("%s: %d", name, code)
		}
		dbtest.Exec(t, r.db, sql[1])
		if body, code := r.get(main_, "default"); code != 200 {
			t.Errorf("%s, undone: %d %s", name, code, body)
		}
	}

	// AWS deactivated the key: its secret is dropped, its profile stays, and a new key brings it back.
	r.later(36 * time.Hour)
	r.aws.With(func(a *fakeaws.AWS) { a.Revoked = true })
	if body, code := r.get(main_, "default"); code != http.StatusForbidden || !strings.Contains(body, "has ended") {
		t.Errorf("a dead key: %d %s", code, body)
	}
	if !dbtest.Get[bool](t, r.db, `SELECT status = 'reauth' AND ciphertext IS NULL FROM aws_connections`) {
		t.Error("the dead key was kept")
	}
	r.aws.With(func(a *fakeaws.AWS) { a.Revoked = false })
	if again := r.must("/v1/connect/key", call{Replaces: id, KeyID: fakeaws.KeyID, KeySecret: fakeaws.Secret}).Connection; again != id {
		t.Errorf("signing in again made a new connection")
	}
	if body, code := r.get(main_, "default"); code != 200 {
		t.Errorf("after signing in again: %d %s", code, body)
	}
}

// No record, no credentials: also not from memory on the next request.
func TestUnloggedCredentialsAreNotKept(t *testing.T) {
	r := newRig(t)
	r.must("/v1/profiles", call{Connection: r.key(), Name: "default", Access: "read"})
	r.on("", "default")
	dbtest.Exec(t, r.db, `ALTER TABLE requests ADD CONSTRAINT log_down CHECK (action <> 'aws-credentials') NOT VALID`)
	for try := 1; try <= 2; try++ {
		if body, code := r.get(main_, "default"); code != http.StatusBadGateway {
			t.Errorf("try %d without a request log: %d %s", try, code, body)
		}
	}
	dbtest.Exec(t, r.db, `ALTER TABLE requests DROP CONSTRAINT log_down`)
	if body, code := r.get(main_, "default"); code != http.StatusOK {
		t.Fatalf("with the request log back: %d %s", code, body)
	}
	if n := dbtest.Get[int](t, r.db, `SELECT count(*) FROM requests WHERE action = 'aws-credentials'`); n != 1 {
		t.Errorf("request log has %d lines", n)
	}
}

func TestKeyRefusals(t *testing.T) {
	r := newRig(t)
	good := call{Label: "dev", Region: "us-east-1", KeyID: fakeaws.KeyID, KeySecret: fakeaws.Secret}
	for why, change := range map[string]func(*call){
		"root user":           func(c *call) { c.KeyID = fakeaws.RootKey },
		"did not accept":      func(c *call) { c.KeyID = "AKIAWRONGDNN7EXAMPLE" },
		"starts with AKIA":    func(c *call) { c.KeyID = "ASIAIOSFODNN7EXAMPLE" },
		"40 characters":       func(c *call) { c.KeySecret = "short" },
		"not an AWS region":   func(c *call) { c.Region = "x.example/" },
		"give the sign-in":    func(c *call) { c.Label = " " },
		"an hour at least":    func(c *call) { c.DisconnectAfter = 60 },
		"no longer there":     func(c *call) { c.Replaces = "nothing" },
		"not in a group that": func(c *call) { c.User = "bob" },
	} {
		dbtest.Exec(t, r.db, `UPDATE users SET sso_groups = 'everyone' WHERE id = 'bob'`)
		c := good
		change(&c)
		r.refused("/v1/connect/key", c, why)
	}
	if n := dbtest.Get[int](t, r.db, `SELECT count(*) FROM aws_connections`); n != 0 {
		t.Errorf("%d refused sign-ins were stored", n)
	}
}

func TestRole(t *testing.T) {
	r := newRig(t)
	id := r.key()
	r.must("/v1/profiles", call{Connection: id, Name: "deploy", Role: fakeaws.Role, Access: "write"})
	last := r.aws.Last("AssumeRole")
	if !strings.Contains(last, "duration=14400") || strings.Contains(last, "ReadOnlyAccess") || !strings.Contains(last, `"Allow"`) || !strings.Contains(last, "bedrock:InvokeModel*") {
		t.Errorf("want the role's own maximum and no direct Bedrock: %s", last)
	}
	r.must("/v1/profiles", call{Connection: id, Name: "look", Role: fakeaws.Role, Access: "read", Duration: 3600})
	if last := r.aws.Last("AssumeRole"); !strings.Contains(last, "duration=3600") || !strings.Contains(last, "ReadOnlyAccess") || strings.Contains(last, `"Allow"`) {
		t.Errorf("read-only role: %s", last)
	}
	p := call{Connection: id, Name: "x", Role: fakeaws.Role, Access: "read"}
	for why, change := range map[string]func(*call){
		"already have a profile": func(c *call) { c.Name = "look" },
		"lowercase letters":      func(c *call) { c.Name = "a b" },
		"did not let":            func(c *call) { c.Role = "arn:aws:iam::" + fakeaws.Account + ":role/other" },
		"not one that quark8s":   func(c *call) { c.Role = "arn:aws:iam::" + fakeaws.Other + ":role/deploy" },
		"a role looks like":      func(c *call) { c.Role = "deploy" },
		"between 15 minutes":     func(c *call) { c.Duration = 13 * 3600 },
		"read-only or write":     func(c *call) { c.Access = "" },
		"no longer there":        func(c *call) { c.User = "bob" }, // someone else's sign-in
	} {
		c := p
		change(&c)
		r.refused("/v1/profiles", c, why)
	}
}

func TestSSO(t *testing.T) {
	r := newRig(t)
	out := r.must("/v1/connect/sso/start", call{Label: "work", Region: "us-east-1", StartURL: "https://d-1234567890.awsapps.com/start"})
	if out.URL != "https://device.example/?user_code=ABCD-EFGH" || out.Code != "ABCD-EFGH" {
		t.Errorf("%+v", out)
	}
	if !r.must("/v1/connect/sso/poll", call{Connection: out.Connection}).Pending {
		t.Error("not approved yet, but not pending")
	}
	r.refused("/v1/connect/sso/poll", call{User: "bob", Connection: out.Connection}, "no longer there")
	r.refused("/v1/profiles", call{Connection: out.Connection, Name: "x", Account: fakeaws.Account, Role: "ReadOnlyAccess", Access: "read"}, "has ended")
	r.refused("/v1/connect/sso/start", call{Label: "x", Region: "us-east-1", StartURL: "https://unknown.awsapps.com/start"}, "check the start URL")
	r.refused("/v1/connect/sso/start", call{Label: "x", Region: "us-east-1", StartURL: "javascript:alert(1)"}, "start URL")

	r.aws.With(func(a *fakeaws.AWS) { a.Approved = true })
	id := r.must("/v1/connect/sso/poll", call{Connection: out.Connection}).Connection
	r.refused("/v1/connect/sso/poll", call{Connection: out.Connection}, "no longer there")

	acc := r.must("/v1/accounts", call{Connection: id})
	if len(acc.Accounts) != 1 || acc.Accounts[0].ID != fakeaws.Account {
		t.Errorf("only allowed accounts are listed: %+v", acc.Accounts)
	}
	if roles := r.must("/v1/accounts", call{Connection: id, Account: fakeaws.Account}).Roles; len(roles) != 2 || roles[0] != (role{"AdministratorAccess", "write"}) || roles[1] != (role{"ReadOnlyAccess", "read"}) {
		t.Errorf("roles: %v", roles)
	}
	r.refused("/v1/accounts", call{Connection: id, Account: fakeaws.Other}, "not one that quark8s")

	for role, want := range map[string]string{"ReadOnlyAccess": "read", "AdministratorAccess": "write"} {
		name := strings.ToLower(role)
		r.must("/v1/profiles", call{Connection: id, Name: name, Account: fakeaws.Account, Role: role, Access: "read"})
		if got := dbtest.Get[string](t, r.db, `SELECT access FROM aws_profiles WHERE name = $1`, name); got != want {
			t.Errorf("%s is %s, want %s", role, got, want)
		}
	}
	r.refused("/v1/profiles", call{Connection: id, Name: "x", Account: fakeaws.Account, Role: "Nope", Access: "read"}, "does not give you")
	r.refused("/v1/profiles", call{Connection: id, Name: "x", Account: fakeaws.Account, Role: "ReadOnlyAccess", Access: "read", Duration: 3600}, "AWS sets")

	r.on("", "readonlyaccess")
	if body, code := r.get(main_, "readonlyaccess"); code != 200 {
		t.Fatalf("%d %s", code, body)
	}
	// An hour later the access token is renewed once, however many commands ask, and the single-use refresh token kept.
	for range 2 {
		r.later(time.Hour)
		n := r.aws.Count("CreateToken refresh_token")
		var wg sync.WaitGroup
		for range 8 {
			wg.Go(func() {
				if body, code := r.get(main_, "readonlyaccess"); code != 200 {
					t.Errorf("%d %s", code, body)
				}
			})
		}
		wg.Wait()
		if got := r.aws.Count("CreateToken refresh_token") - n; got != 1 {
			t.Errorf("%d refreshes, want 1", got)
		}
	}
	// The operator no longer counts the permission set as read-only: the user agreed to something else.
	r.b.rules.readOnlyRoles = nil
	if body, code := r.get(main_, "readonlyaccess"); code != http.StatusForbidden || !strings.Contains(body, "has changed") {
		t.Errorf("%d %s", code, body)
	}
}

func TestLogin(t *testing.T) {
	r := newRig(t)
	out := r.must("/v1/connect/login/start", call{Label: "console", Region: "us-east-1", DisconnectAfter: 8 * 3600})
	u, err := url.Parse(out.URL)
	if err != nil || u.Path != "/v1/authorize" || u.Query().Get("client_id") != loginClient || u.Query().Get("code_challenge_method") != "SHA-256" {
		t.Fatalf("%s", out.URL)
	}
	state := u.Query().Get("state")
	r.aws.Authorize(u.Query().Get("code_challenge"))
	r.refused("/v1/connect/login/finish", call{Connection: out.Connection, Code: "!!"}, "not the code")
	r.refused("/v1/connect/login/finish", call{Connection: out.Connection, Code: fakeaws.Pasted("other", fakeaws.Code)}, "another sign-in")
	r.refused("/v1/connect/login/finish", call{Connection: out.Connection, Code: fakeaws.Pasted(state, "no-permission")}, "SignInLocalDevelopmentAccess")
	r.refused("/v1/connect/login/finish", call{User: "bob", Connection: out.Connection, Code: fakeaws.Pasted(state, fakeaws.Code)}, "no longer there")
	id := r.must("/v1/connect/login/finish", call{Connection: out.Connection, Code: " " + fakeaws.Pasted(state, fakeaws.Code) + "\n"}).Connection
	if !dbtest.Get[bool](t, r.db, `SELECT identity LIKE '%assumed-role/dev/jane' AND disconnect_at BETWEEN now() + interval '7 hours' AND now() + interval '9 hours' FROM aws_connections`) {
		t.Error("identity or end is wrong")
	}

	r.refused("/v1/profiles", call{Connection: id, Name: "x", Access: "read"}, "name a role")
	r.must("/v1/profiles", call{Connection: id, Name: "me", Access: "write"})
	r.must("/v1/profiles", call{Connection: id, Name: "look", Role: fakeaws.Role, Access: "read"})
	if last := r.aws.Last("AssumeRole"); !strings.Contains(last, "duration=3600") {
		t.Errorf("a chained role lasts an hour at most: %s", last)
	}
	r.on("", "me")
	first, code := r.get(main_, "me")
	if code != 200 {
		t.Fatal(first)
	}
	r.later(10 * time.Minute) // the 15-minute credentials are renewed, with the same DPoP key
	second, code := r.get(main_, "me")
	if code != 200 || first == second {
		t.Errorf("not renewed: %d %s", code, second)
	}
	r.later(10 * time.Minute)
	r.aws.With(func(a *fakeaws.AWS) { a.Revoked = true })
	if body, code := r.get(main_, "me"); code != http.StatusForbidden || !strings.Contains(body, "sign in again") {
		t.Errorf("%d %s", code, body)
	}
	r.aws.With(func(a *fakeaws.AWS) { a.Revoked = false })
	r.later(9 * time.Hour)
	if err := r.b.store.tidy(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !dbtest.Get[bool](t, r.db, `SELECT ciphertext IS NULL FROM aws_connections`) {
		t.Error("a sign-in past its end keeps its secret")
	}
}

func TestTidyAndLimits(t *testing.T) {
	r := newRig(t)
	for range maxConns + 1 { // the user gave up on each: not in their way
		r.must("/v1/connect/login/start", call{Label: "x", Region: "us-east-1"})
	}
	if n := dbtest.Get[int](t, r.db, `SELECT count(*) FROM aws_connections`); n != maxPending {
		t.Errorf("%d started sign-ins, want %d", n, maxPending)
	}
	dbtest.Exec(t, r.db, `UPDATE aws_connections SET created = now() - interval '16 minutes'`)
	r.login()
	if err := r.b.store.tidy(t.Context()); err != nil {
		t.Fatal(err)
	}
	if n := dbtest.Get[int](t, r.db, `SELECT count(*) FROM aws_connections`); n != 1 {
		t.Errorf("%d connections, want the finished one", n)
	}
	dbtest.Exec(t, r.db, `INSERT INTO aws_connections (id, user_id, kind, label, status, region)
		SELECT 'c' || n, 'jane', 'key', 'x', 'ok', 'us-east-1' FROM generate_series(2, $1) n`, maxConns)
	r.refused("/v1/connect/login/start", call{Label: "x", Region: "us-east-1"}, "already")
}

// The real services' addresses, which the fake hides.
func TestLoginAddress(t *testing.T) {
	_, link, err := (&awsAPI{}).startLogin(t.Context(), "us-east-1")
	if err != nil || !strings.HasPrefix(link, "https://us-east-1.signin.aws.amazon.com/v1/authorize?") {
		t.Errorf("%s %v", link, err)
	}
	if !strings.Contains(link, url.QueryEscape("https://us-east-1.signin.aws.amazon.com/v1/sessions/confirmation")) {
		t.Error("redirect", link)
	}
}
