package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"shared/db/dbtest"
)

// fakeBroker answers what a test sets and records the calls.
type fakeBroker struct {
	calls []string // "path user"
	last  awsCall
	reply map[string]any
	code  int
}

func (f *fakeBroker) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.last = awsCall{}
	_ = json.NewDecoder(r.Body).Decode(&f.last)
	f.calls = append(f.calls, r.URL.Path+" "+f.last.User)
	w.WriteHeader(f.code)
	_ = json.NewEncoder(w).Encode(f.reply)
}

type awsRig struct {
	t       *testing.T
	g       *gateway
	db      *pgxpool.Pool
	prov    *fakeProv
	broker  *fakeBroker
	running map[string]bool // by actor name
}

// newAWSRig is a gateway with AWS on for the group aws_users, and jane with a main workspace and an extra one, lab.
func newAWSRig(t *testing.T) *awsRig {
	t.Helper()
	pool := dbtest.New(t)
	seedUser(t, pool, "jane")
	seedUser(t, pool, "bob")
	seedExtra(t, pool, "jane", "lab", "base")
	r := &awsRig{t: t, db: pool, prov: &fakeProv{}, broker: &fakeBroker{code: 200}, running: map[string]bool{actorName: true}}
	srv := httptest.NewServer(r.broker)
	t.Cleanup(srv.Close)
	reg := &pgRegistry{db: pool, team: "acme", limit: 10, now: time.Now, aws: true}
	r.g = newGateway("X-Forwarded-Email", reg, r.prov, 8080, &routerDialer{})
	r.g.aws = &awsAccess{db: pool, api: srv.URL, broker: "http://broker:8080", client: srv.Client()}
	r.g.awsGroups = parseAdminGroups("aws_users")
	r.g.actorRunning = func(_ context.Context, ref actorRef) (bool, error) { return r.running[ref.name], nil }
	dbtest.Exec(t, pool, `INSERT INTO aws_connections (id, user_id, kind, label, status, identity, account, region) VALUES
		('c1', 'jane', 'key', 'Dev key', 'ok', 'arn:aws:iam::111122223333:user/jane', '111122223333', 'us-east-1'),
		('c2', 'jane', 'sso', 'Work', 'reauth', 'https://d-1.awsapps.com/start', '', 'eu-west-1'),
		('c3', 'jane', 'sso', 'Started', 'pending', '', '', 'us-east-1'),
		('b1', 'bob', 'key', 'Bob key', 'ok', 'arn:aws:iam::111122223333:user/bob', '111122223333', 'us-east-1')`)
	dbtest.Exec(t, pool, `INSERT INTO aws_profiles (user_id, name, connection_id, account, role, region, access) VALUES
		('jane', 'default', 'c1', '111122223333', '', 'us-east-1', 'read'),
		('jane', 'deploy', 'c1', '111122223333', 'arn:aws:iam::111122223333:role/deploy', 'us-east-1', 'write'),
		('bob', 'bobs', 'b1', '111122223333', '', 'us-east-1', 'read')`)
	return r
}

const awsUser = "deckhand_users,deckhand_multi_workspaces,aws_users"

func (r *awsRig) do(method, path, groups string, form url.Values) (int, string, http.Header) {
	r.t.Helper()
	req := httptest.NewRequest(method, awsPath+path, strings.NewReader(form.Encode()))
	req.Host = "t4.example"
	req.Header.Set("Origin", "https://t4.example")
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("X-Forwarded-Email", "jane@example.org")
	req.Header.Set("X-Forwarded-Groups", groups)
	w := httptest.NewRecorder()
	r.g.ServeHTTP(w, req)
	return w.Code, w.Body.String(), w.Header()
}

func (r *awsRig) on() []string {
	r.t.Helper()
	return dbtest.Get[[]string](r.t, r.db, `SELECT coalesce(array_agg(user_id || '/' || workspace || '/' || profile ORDER BY 1), '{}') FROM aws_workspace_profiles`)
}

func TestAWSPageIsForItsGroup(t *testing.T) {
	r := newAWSRig(t)
	for groups, want := range map[string]int{awsUser: 200, "deckhand_users": 403, "": 403, defaultAdminGroups: 403} {
		if code, _, _ := r.do("GET", "", groups, nil); code != want {
			t.Errorf("groups %q: %d, want %d", groups, code, want)
		}
		if code, _, _ := r.do("POST", "/workspace", groups, url.Values{"workspace": {""}, "profile": {"default"}}); want == 403 && code != 403 {
			t.Errorf("POST with groups %q: %d", groups, code)
		}
	}
	r.g.aws = nil
	if code, _, _ := r.do("GET", "", awsUser, nil); code != 403 {
		t.Errorf("without the add-on: %d", code)
	}
}

func TestAWSOverview(t *testing.T) {
	r := newAWSRig(t)
	_, body, _ := r.do("GET", "", awsUser, nil)
	for _, want := range []string{"Dev key", "arn:aws:iam::111122223333:user/jane", "Sign in again", "Main workspace", ">lab<", "Can make changes"} {
		if !strings.Contains(body, want) {
			t.Errorf("no %q", want)
		}
	}
	for _, not := range []string{"Bob key", "bobs", "Started"} {
		if strings.Contains(body, not) {
			t.Errorf("shows %q", not)
		}
	}
	// Without the right to extra workspaces, only the main one.
	if _, body, _ := r.do("GET", "", "aws_users", nil); strings.Contains(body, ">lab<") {
		t.Error("shows an extra workspace to someone who may not use them")
	}
}

func TestAWSWorkspaceSwitch(t *testing.T) {
	r := newAWSRig(t)
	save := func(groups, ws string, confirm bool, profiles ...string) string {
		f := url.Values{"workspace": {ws}, "profile": profiles}
		if confirm {
			f.Set("confirm", "1")
		}
		_, body, _ := r.do("POST", "/workspace", groups, f)
		return body
	}
	save(awsUser, "", false, "default")
	if got := r.on(); !slices.Equal(got, []string{"jane//default"}) {
		t.Fatalf("on: %v", got)
	}
	// The running one gets its profiles and both get their own egress policy: only the main one the broker's rule.
	if want := []string{"acme-u-jane/workspace http://broker:8080: default"}; !slices.Equal(r.prov.aws, want) {
		t.Errorf("pushed %v, want %v", r.prov.aws, want)
	}
	if n := len(r.prov.egressOpts); n != 2 || !r.prov.egressOpts[0].AWS || r.prov.egressOpts[1].AWS {
		t.Errorf("egress %+v", r.prov.egressOpts)
	}

	if body := save(awsUser, "", false, "default", "deploy"); !strings.Contains(body, "Nothing was changed") || len(r.on()) != 1 {
		t.Errorf("a write profile went on without the user's agreement: %v", r.on())
	}
	save(awsUser, "", true, "default", "deploy")
	if len(r.on()) != 2 {
		t.Errorf("on: %v", r.on())
	}
	save(awsUser, "", false, "deploy") // already agreed to
	if got := r.on(); !slices.Equal(got, []string{"jane//deploy"}) {
		t.Errorf("on: %v", got)
	}

	// Someone else's profile, a workspace that isn't theirs, an extra one without the right to it.
	save(awsUser, "", true, "bobs")
	save(awsUser, "nope", true, "default")
	save("aws_users", "lab", true, "default")
	if got := r.on(); len(got) != 0 {
		t.Errorf("on: %v", got)
	}

	r.prov.awsErr = errAWSUnsupported
	if body := save(awsUser, "", false, "default"); !strings.Contains(body, "older version") {
		t.Error("an old image is not explained")
	}
	r.prov.awsErr, r.prov.awsSkipped = nil, []string{"default"}
	if body := save(awsUser, "", false, "default"); !strings.Contains(body, "has its own ~/.aws/config entry for default") {
		t.Error("a name the user has already is not explained")
	}

	// A sleeping workspace is not woken; it gets its profiles when it wakes.
	r.prov.aws, r.prov.awsSkipped = nil, nil
	save(awsUser, "lab", false, "default")
	r.running["lab"] = true
	r.prov.aws = nil
	r.g.pushAWSOnWake(t.Context(), "jane")
	if !slices.Contains(r.prov.aws, "acme-u-jane/lab http://broker:8080: default") {
		t.Errorf("on wake: %v", r.prov.aws)
	}
}

func TestAWSRemove(t *testing.T) {
	r := newAWSRig(t)
	dbtest.Exec(t, r.db, `INSERT INTO aws_workspace_profiles VALUES ('jane', '', 'default'), ('bob', '', 'bobs')`)
	r.do("POST", "/disconnect", awsUser, url.Values{"connection": {"b1"}})
	r.do("POST", "/profile/remove", awsUser, url.Values{"name": {"bobs"}})
	if n := dbtest.Get[int](t, r.db, `SELECT count(*) FROM aws_workspace_profiles WHERE user_id = 'bob'`); n != 1 {
		t.Error("removed someone else's")
	}
	r.do("POST", "/disconnect", awsUser, url.Values{"connection": {"c1"}})
	if n := dbtest.Get[int](t, r.db, `SELECT count(*) FROM aws_profiles WHERE user_id = 'jane'`); n != 0 {
		t.Error("the sign-in's profiles are left")
	}
	if last := r.prov.egressOpts[len(r.prov.egressOpts)-2]; last.AWS || !slices.Contains(r.prov.aws, "acme-u-jane/workspace http://broker:8080:") {
		t.Errorf("the workspace keeps it: %+v %v", last, r.prov.aws)
	}
}

func TestAWSSignIn(t *testing.T) {
	r := newAWSRig(t)
	for _, kind := range []string{"sso", "login", "key"} {
		if code, body, _ := r.do("GET", "/connect?kind="+kind, awsUser, nil); code != 200 || !strings.Contains(body, `name="kind" value="`+kind+`"`) {
			t.Errorf("%s form: %d", kind, code)
		}
	}
	// A key: the broker's own words when it refuses, on to a profile when it works.
	form := url.Values{"kind": {"key"}, "label": {"k"}, "region": {"us-east-1"}, "key_id": {"AKIAX"}, "key_secret": {"hunter2"}, "disconnect_after": {"28800"}}
	r.broker.code, r.broker.reply = 422, map[string]any{"error": "this is the root user"}
	if _, body, _ := r.do("POST", "/connect", awsUser, form); !strings.Contains(body, "This is the root user.") || strings.Contains(body, "hunter2") {
		t.Errorf("refusal: %s", body)
	}
	r.broker.code, r.broker.reply = 200, map[string]any{"connection": "c2"}
	if code, _, h := r.do("POST", "/connect", awsUser, form); code != 303 || h.Get("Location") != awsPath+"/profile?connection=c2" {
		t.Errorf("%d %s", code, h.Get("Location"))
	}
	if r.broker.last != (awsCall{User: "jane", Label: "k", Region: "us-east-1", KeyID: "AKIAX", KeySecret: "hunter2", DisconnectAfter: 28800}) {
		t.Errorf("sent %+v", r.broker.last)
	}
	if d := dbtest.Get[string](t, r.db, `SELECT string_agg(detail, ' ') FROM requests`); strings.Contains(d, "hunter2") || strings.Contains(d, "AKIAX") {
		t.Errorf("request log: %s", d)
	}

	r.broker.reply = map[string]any{"connection": "c9", "url": "https://device.example/?user_code=AB", "code": "AB-CD"}
	if _, body, _ := r.do("POST", "/connect", awsUser, url.Values{"kind": {"sso"}}); !strings.Contains(body, "AB-CD") || !strings.Contains(body, "https://device.example/?user_code=AB") {
		t.Error("no code to approve")
	}
	r.broker.reply = map[string]any{"connection": "c9", "pending": true}
	if _, body, _ := r.do("POST", "/approve", awsUser, url.Values{"connection": {"c9"}, "script": {"1"}}); strings.TrimSpace(body) != `{"error":"","to":""}` {
		t.Errorf("poll: %s", body)
	}
	if _, body, _ := r.do("POST", "/approve", awsUser, url.Values{"connection": {"c9"}, "url": {"javascript:alert(1)"}}); strings.Contains(body, "javascript:alert") || !strings.Contains(body, "not seen your approval") {
		t.Error("poll without scripts")
	}
	r.broker.reply = map[string]any{"connection": "c1"} // it has profiles: signed in again
	if _, body, _ := r.do("POST", "/approve", awsUser, url.Values{"connection": {"c9"}, "script": {"1"}}); !strings.Contains(body, `"to":"`+awsPath+`"`) {
		t.Errorf("done: %s", body)
	}
	r.broker.reply = map[string]any{"connection": "c9", "url": "https://signin.example/v1/authorize"}
	if _, body, _ := r.do("POST", "/connect", awsUser, url.Values{"kind": {"login"}}); !strings.Contains(body, "https://signin.example/v1/authorize") {
		t.Error("no link to sign in")
	}
	if code, _, h := r.do("POST", "/paste", awsUser, url.Values{"connection": {"c9"}, "code": {"abc"}}); code != 303 || !strings.HasPrefix(h.Get("Location"), awsPath) {
		t.Errorf("paste: %d", code)
	}

	// Someone else's sign-in is not there.
	if _, body, _ := r.do("GET", "/profile?connection=b1", awsUser, nil); !strings.Contains(body, "no longer there") {
		t.Error("bob's sign-in opened")
	}
	r.broker.reply = map[string]any{"roles": []map[string]string{{"name": "Admin", "access": "write"}, {"name": "ReadOnlyAccess", "access": "read"}}}
	if _, body, _ := r.do("GET", "/profile?connection=c2&account=111122223333", awsUser, nil); !strings.Contains(body, `<option value="ReadOnlyAccess" selected>ReadOnlyAccess (read-only)`) {
		t.Error("the read-only permission set is not the default")
	}
	r.broker.code, r.broker.reply = 500, nil
	if _, body, _ := r.do("POST", "/connect", awsUser, form); !strings.Contains(body, "not working right now") {
		t.Error("a broken broker is not explained")
	}
}

func TestAWSCrossOrigin(t *testing.T) {
	r := newAWSRig(t)
	req := httptest.NewRequest("POST", awsPath+"/workspace", strings.NewReader("workspace=&profile=default"))
	req.Host = "t4.example"
	req.Header.Set("Origin", "https://evil.example")
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("X-Forwarded-Email", "jane@example.org")
	req.Header.Set("X-Forwarded-Groups", awsUser)
	w := httptest.NewRecorder()
	r.g.ServeHTTP(w, req)
	if w.Code != 403 || len(r.on()) != 0 {
		t.Errorf("%d %v", w.Code, r.on())
	}
}

func TestAWSEgress(t *testing.T) {
	p := &ateProvisioner{templateDir: testTemplates, egressFile: filepath.Join(testTemplates, "egress-policy.yaml")}
	ref := actorRef{"acme-u-jane", "workspace"}
	without, err := p.egressPolicy(ref, "base", egressOptions{})
	if err != nil {
		t.Fatal(err)
	}
	with, err := p.egressPolicy(ref, "base", egressOptions{workspaceConfig: workspaceConfig{AWS: true}})
	if err != nil {
		t.Fatal(err)
	}
	if len(with.Rules) != len(without.Rules)+1 || with.Rules[len(with.Rules)-1].GetHttp().GetHostnames()[0] != "aws-credential-broker.deckhand-acme.svc.cluster.local" {
		t.Errorf("rules: %v", with.Rules)
	}
	if (workspaceConfig{AWS: true}).prefix() != "" {
		t.Error("AWS must not change the template: turning a profile on would need a new workspace")
	}
	// Without the add-on, no workspace has the rule, whatever is on record.
	pool := dbtest.New(t)
	seedUser(t, pool, "jane")
	dbtest.Exec(t, pool, `INSERT INTO aws_connections (id, user_id, kind, label, region) VALUES ('c', 'jane', 'key', 'k', 'us-east-1')`)
	dbtest.Exec(t, pool, `INSERT INTO aws_profiles VALUES ('jane', 'p', 'c', '1', '', 'us-east-1', 'read')`)
	dbtest.Exec(t, pool, `INSERT INTO aws_workspace_profiles VALUES ('jane', '', 'p')`)
	for _, on := range []bool{true, false} {
		reg := &pgRegistry{db: pool, team: "acme", limit: 10, now: time.Now, aws: on}
		if ws, err := reg.LookupUser(t.Context(), "jane"); err != nil || ws.AWS != on {
			t.Errorf("add-on %v: %+v %v", on, ws, err)
		}
	}
}

// The broker goes by the recorded groups, so losing the last one must be recorded; a missing header must not wipe others.
func TestNoteGroupsAWS(t *testing.T) {
	r := newAWSRig(t)
	for _, c := range []struct{ had, header, want string }{
		{"aws_users", "", ""},
		{"aws_users,deckhand_users", "deckhand_users", "deckhand_users"},
		{"deckhand_users", "", "deckhand_users"},
	} {
		dbtest.Exec(t, r.db, `UPDATE users SET sso_groups = $1 WHERE id = 'jane'`, c.had)
		req := httptest.NewRequest("GET", "/", nil)
		req.Header.Set("X-Forwarded-Groups", c.header)
		r.g.noteGroups(&workspace{User: "jane", Groups: c.had}, req)
		var got string
		for range 50 {
			if got = dbtest.Get[string](t, r.db, `SELECT sso_groups FROM users WHERE id = 'jane'`); got == c.want {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		if got != c.want {
			t.Errorf("had %q, sent %q: recorded %q, want %q", c.had, c.header, got, c.want)
		}
	}
}
