package main

// AWS access from workspaces: /quark8s/settings/aws, with the slipway-aws add-on (WORKSPACE_AWS_ENABLED) and for the SSO
// groups in WORKSPACE_AWS_GROUPS. Being an admin is not enough.
//
// The user signs in to AWS here (IAM Identity Center, `aws login`, an IAM key), makes named profiles, and turns each on
// for the workspaces that may use it. aws-credential-broker holds the sign-ins and applies the rules on every request
// (its policy.go). This page only shows them, passes on what the user typed, and stores which workspace has which profile:
// what only the user's click here can change. A workspace with a profile gets one egress rule, for the broker, and its
// ~/.aws/config names the profiles. No credential passes through this service on the way to a workspace.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"shared/db"
)

const awsPath = settingsPath + "/aws"

// awsAccess is the page's data and its way to the broker.
type awsAccess struct {
	db     *pgxpool.Pool
	api    string // https://<broker>:8443
	broker string // http://<broker>:8080, what workspaces ask
	client *http.Client
}

func awsFromEnv(pool *pgxpool.Pool, d *routerDialer) (*awsAccess, adminGroups, error) {
	groups, host := parseAdminGroups(os.Getenv("WORKSPACE_AWS_GROUPS")), os.Getenv("CLOUD_BROKER_HOST")
	if len(groups) == 0 {
		return nil, nil, errors.New("WORKSPACE_AWS_GROUPS names no group")
	}
	if host == "" {
		return nil, nil, errors.New("CLOUD_BROKER_HOST is required")
	}
	return &awsAccess{db: pool, api: "https://" + host + ":8443", broker: "http://" + host + ":8080",
		client: &http.Client{Timeout: 40 * time.Second, Transport: brokerTransport{d, strings.TrimSuffix(host, ".cluster.local")}}}, groups, nil
}

// brokerTransport shows the broker this pod's certificate, as the router gets it, read again for every request: kubelet
// rotates it. Requests are rare.
type brokerTransport struct {
	d          *routerDialer
	serverName string
}

func (b brokerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	cfg, err := b.d.tlsConfig()
	if err != nil {
		return nil, err
	}
	cfg.ServerName = b.serverName
	return (&http.Transport{TLSClientConfig: cfg, DisableKeepAlives: true, TLSHandshakeTimeout: 10 * time.Second}).RoundTrip(r)
}

// mayUseAWS: the add-on is there and the user is in one of its groups. The broker checks the group again, as recorded.
func (g *gateway) mayUseAWS(r *http.Request) bool {
	return g.aws != nil && g.awsGroups.member(r.Header.Values(g.groupsHeader))
}

// ---- The broker's API (services/aws-credential-broker/connect.go)

type awsCall struct {
	User            string `json:"user"`
	Label           string `json:"label,omitempty"`
	Region          string `json:"region,omitempty"`
	StartURL        string `json:"start_url,omitempty"`
	KeyID           string `json:"key_id,omitempty"`
	KeySecret       string `json:"key_secret,omitempty"`
	DisconnectAfter int64  `json:"disconnect_after_s,omitempty"`
	Replaces        string `json:"replaces,omitempty"`
	Connection      string `json:"connection,omitempty"`
	Code            string `json:"code,omitempty"`
	Name            string `json:"name,omitempty"`
	Account         string `json:"account,omitempty"`
	Role            string `json:"role,omitempty"`
	Access          string `json:"access,omitempty"`
	Duration        int64  `json:"duration_s,omitempty"`
}

type awsReply struct {
	Connection string                          `json:"connection"`
	URL        string                          `json:"url"`
	Code       string                          `json:"code"`
	Pending    bool                            `json:"pending"`
	Accounts   []struct{ ID, Name string }     `json:"accounts"`
	Roles      []struct{ Name, Access string } `json:"roles"`
	Error      string                          `json:"error"`
}

// awsRefusal is a refusal the broker wrote for the user.
type awsRefusal string

func (e awsRefusal) Error() string { return string(e) }

func (a *awsAccess) call(ctx context.Context, path string, in awsCall) (awsReply, error) {
	body, err := json.Marshal(in)
	if err != nil {
		return awsReply{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.api+path, bytes.NewReader(body))
	if err != nil {
		return awsReply{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := a.client.Do(req)
	if err != nil {
		return awsReply{}, err
	}
	defer resp.Body.Close()
	var out awsReply
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&out); err != nil {
		return out, fmt.Errorf("broker %s: HTTP %d: %w", path, resp.StatusCode, err)
	}
	switch {
	case resp.StatusCode == http.StatusOK:
		return out, nil
	case out.Error != "":
		return out, awsRefusal(out.Error)
	}
	return out, fmt.Errorf("broker %s: HTTP %d", path, resp.StatusCode)
}

// ---- Data

type awsConnection struct {
	ID, Kind, Label, Status, Identity, Account, Region string
	Ends                                               time.Time
	Profiles                                           int
}

func (c awsConnection) KindName() string {
	return map[string]string{"sso": "IAM Identity Center", "login": "AWS console sign-in", "key": "Access key"}[c.Kind]
}

type awsProfile struct {
	Name, Connection, Label, Account, Role, Region, Access string
	Seconds                                                int64
}

func (p awsProfile) Write() bool { return p.Access != "read" }

func (p awsProfile) Lasts() string {
	if p.Seconds == 0 {
		return "longest AWS allows"
	}
	return (time.Duration(p.Seconds) * time.Second).String()
}

func (a *awsAccess) connections(ctx context.Context, user string) ([]awsConnection, error) {
	rows, err := a.db.Query(ctx, `SELECT c.id, c.kind, c.label, c.status, c.identity, c.account, c.region, c.disconnect_at,
			(SELECT count(*) FROM aws_profiles p WHERE p.connection_id = c.id)
		FROM aws_connections c WHERE c.user_id = $1 AND c.status <> 'pending' ORDER BY c.created`, user)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (c awsConnection, err error) {
		var ends db.Time
		err = r.Scan(&c.ID, &c.Kind, &c.Label, &c.Status, &c.Identity, &c.Account, &c.Region, &ends, &c.Profiles)
		c.Ends = ends.Time
		return c, err
	})
}

func (a *awsAccess) profiles(ctx context.Context, user string) ([]awsProfile, error) {
	rows, err := a.db.Query(ctx, `SELECT p.name, p.connection_id, c.label, p.account, p.role, p.region, p.access, p.duration_s
		FROM aws_profiles p JOIN aws_connections c ON c.id = p.connection_id WHERE p.user_id = $1 ORDER BY p.name`, user)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (p awsProfile, err error) {
		err = r.Scan(&p.Name, &p.Connection, &p.Label, &p.Account, &p.Role, &p.Region, &p.Access, &p.Seconds)
		return p, err
	})
}

// enabled is which profiles are on, by workspace name ("" the main one).
func (a *awsAccess) enabled(ctx context.Context, user string) (map[string][]string, error) {
	rows, err := a.db.Query(ctx, `SELECT workspace, profile FROM aws_workspace_profiles WHERE user_id = $1 ORDER BY profile`, user)
	if err != nil {
		return nil, err
	}
	out := map[string][]string{}
	var ws, p string
	_, err = pgx.ForEachRow(rows, []any{&ws, &p}, func() error {
		out[ws] = append(out[ws], p)
		return nil
	})
	return out, err
}

// enable makes profiles exactly the ones that are on for a workspace. The foreign keys refuse anything not the user's.
func (a *awsAccess) enable(ctx context.Context, user, ws string, profiles []string) error {
	return pgx.BeginFunc(ctx, a.db, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `DELETE FROM aws_workspace_profiles WHERE user_id = $1 AND workspace = $2`, user, ws); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO aws_workspace_profiles (user_id, workspace, profile) SELECT $1, $2, unnest($3::text[])`, user, ws, profiles)
		return err
	})
}

// ---- Getting it into workspaces

// pushAWS gives owner's workspaces the egress rule and the profiles they have now. A sleeping one gets its profiles when
// it wakes (pushAWSOnWake): a push would wake it. problems are for the user.
func (g *gateway) pushAWS(ctx context.Context, user string) (problems []string) {
	owner, err := g.reg.LookupUser(ctx, user) // read again: what the workspaces may reach has changed
	if err != nil || owner == nil {
		slog.Error("aws push", "user", user, "err", err)
		return []string{"Your workspaces could not be updated. Save again to retry."}
	}
	if err := g.applyEgress(ctx, owner, ownerEgress(owner)); err != nil {
		problems = append(problems, "Network access to AWS credentials could not be updated for every workspace. Save again to retry.")
	}
	return append(problems, g.pushAWSProfiles(ctx, owner)...)
}

func (g *gateway) pushAWSProfiles(ctx context.Context, owner *workspace) (problems []string) {
	profiles, err := g.aws.profiles(ctx, owner.User)
	on, err2 := g.aws.enabled(ctx, owner.User)
	if err := errors.Join(err, err2); err != nil {
		slog.Error("aws profiles", "user", owner.User, "err", err)
		return []string{"Your workspaces could not be updated. Save again to retry."}
	}
	for _, ws := range append([]*workspace{owner}, g.extras(ctx, owner)...) {
		if ws.Status != statusReady || g.actorRunning == nil {
			continue
		}
		if running, err := g.actorRunning(ctx, ws.Ref); err != nil || !running {
			continue
		}
		mine := slices.DeleteFunc(slices.Clone(profiles), func(p awsProfile) bool { return !slices.Contains(on[ws.Name], p.Name) })
		skipped, err := g.prov.AWSProfiles(ctx, ws.Ref, g.aws.broker, mine)
		switch {
		case errors.Is(err, errAWSUnsupported):
			if len(mine) > 0 {
				problems = append(problems, awsLabel(ws.Name)+" runs an older version without the AWS CLI. Update it on the Dashboard; the profiles appear then.")
			}
		case err != nil:
			slog.Warn("push aws profiles", "user", owner.User, "name", ws.Name, "err", err)
			problems = append(problems, awsLabel(ws.Name)+" did not take the change. Save again to retry.")
		case len(skipped) > 0:
			problems = append(problems, fmt.Sprintf("%s has its own ~/.aws/config entry for %s, which stays in use. Remove it there or rename the profile here.", awsLabel(ws.Name), strings.Join(skipped, ", ")))
		}
	}
	return problems
}

// pushAWSOnWake brings a workspace that was asleep or was just updated up to date (idleController.onAwake).
func (g *gateway) pushAWSOnWake(ctx context.Context, user string) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if owner, err := g.reg.LookupUser(ctx, user); err == nil && owner != nil {
		_ = g.pushAWSProfiles(ctx, owner)
	}
}

func awsLabel(name string) string {
	if name == "" {
		return "Your main workspace"
	}
	return "Workspace " + name
}

// ---- The page

type awsWorkspace struct {
	Name, Label string
	Profiles    []awsSwitch
	AnyWrite    bool
}

type awsSwitch struct {
	awsProfile
	On bool
}

type awsView struct {
	onboardView // the sidebar's
	Connections []awsConnection
	Profiles    []awsProfile
	Machines    []awsWorkspace

	// The steps, one at a time; empty on the overview.
	Step       string // connect, approve (Identity Center), paste (aws login), profile
	Kind       string
	Connection awsConnection // the one being renewed, or the profile's
	Pending    string        // the started sign-in
	URL, Code  string
	Accounts   []struct{ ID, Name string }
	Account    string
	Roles      []struct{ Name, Access string }
	Suggest    string
}

func (g *gateway) serveAWS(w http.ResponseWriter, r *http.Request, email string) {
	if !g.mayUseAWS(r) {
		slog.Warn("aws settings refused", "email", email, "path", r.URL.Path)
		page(w, http.StatusForbidden, "AWS access is not available to you. Ask an admin to add you to its group.")
		return
	}
	if r.Method != http.MethodGet && (r.Method != http.MethodPost || !sameOrigin(r)) {
		page(w, http.StatusForbidden, "Cross-origin request refused.")
		return
	}
	ws, err := g.reg.Lookup(r.Context(), email)
	g.noteGroups(ws, r)
	g.noteSSOSeen(ws)
	if err != nil {
		slog.Error("registry", "err", err)
		page(w, http.StatusServiceUnavailable, "Looking up your workspace failed. Try again in a minute.")
		return
	}
	if ws == nil {
		http.Redirect(w, r, setupPath, http.StatusSeeOther)
		return
	}
	a := awsRequest{g, w, r, ws}
	switch r.Method + " " + strings.TrimPrefix(r.URL.Path, awsPath) {
	case "GET ":
		a.overview("", "")
	case "GET /connect":
		a.connectForm("")
	case "POST /connect":
		a.connect()
	case "POST /approve":
		a.approve()
	case "POST /paste":
		a.paste()
	case "GET /profile":
		a.profileForm(r.URL.Query().Get("connection"), r.URL.Query().Get("account"), "")
	case "POST /profile":
		a.addProfile()
	case "POST /profile/remove":
		a.removeProfile()
	case "POST /disconnect":
		a.disconnect()
	case "POST /workspace":
		a.saveWorkspace()
	default:
		page(w, http.StatusNotFound, "Not found.")
	}
}

// awsRequest is one request of a user who may use AWS and has a workspace.
type awsRequest struct {
	g  *gateway
	w  http.ResponseWriter
	r  *http.Request
	ws *workspace
}

func (a awsRequest) call(path string, in awsCall) (awsReply, string) {
	in.User = a.ws.User
	out, err := a.g.aws.call(a.r.Context(), path, in)
	return out, awsProblem(a.ws.User, err)
}

// awsProblem is what to tell the user about err.
func awsProblem(user string, err error) string {
	var no awsRefusal
	switch {
	case err == nil:
		return ""
	case errors.As(err, &no):
		s := string(no)
		return strings.ToUpper(s[:1]) + s[1:] + "."
	}
	slog.Error("aws", "user", user, "err", err)
	return "AWS access is not working right now. Try again in a minute."
}

func (a awsRequest) log(action, result, detail string) {
	a.g.log(requestLog{User: a.ws.User, Email: a.ws.Email, Action: action, Result: result, Detail: detail, Ref: a.ws.Ref})
}

// machines are the user's workspaces a profile can be turned on for, as Your workspaces lists them.
func (a awsRequest) machines() []*workspace {
	out := []*workspace{a.ws}
	if sr, _ := a.w.(settingsResponse); sr.extras {
		out = append(out, a.g.extras(a.r.Context(), a.ws)...)
	}
	return out
}

func (a awsRequest) show(v awsView) {
	sr, _ := a.w.(settingsResponse)
	email := a.ws.Email
	v.Email, v.Advanced, v.AWS, v.CurrentExtra, v.Status = email, sr.admin, true, sr.currentExtra, a.ws.Status
	v.Initial, v.Admin = strings.ToUpper(string([]rune(email)[:1])), a.g.admin != nil && sr.admin
	v.Nav = navBar(settingsPath, v.Admin, false)
	v.GitHubLogin, v.GitSaved = githubLogin(a.ws), a.ws.GitName != "" && a.ws.GitEmail != ""
	v.Multiple = sr.extras && len(a.ws.Extras) > 0
	a.w.Header().Set("Content-Type", "text/html; charset=utf-8")
	a.w.Header().Set("Cache-Control", "no-store")
	if err := awsPage.Execute(a.w, v); err != nil {
		slog.Error("aws page", "err", err)
	}
}

func (a awsRequest) overview(problem, notice string) {
	ctx := a.r.Context()
	v := awsView{}
	v.Error, v.Notice = problem, notice
	var err1, err2, err3 error
	var on map[string][]string
	v.Connections, err1 = a.g.aws.connections(ctx, a.ws.User)
	v.Profiles, err2 = a.g.aws.profiles(ctx, a.ws.User)
	on, err3 = a.g.aws.enabled(ctx, a.ws.User)
	if err := errors.Join(err1, err2, err3); err != nil {
		v.Error = awsProblem(a.ws.User, err)
	}
	for _, ws := range a.machines() {
		m := awsWorkspace{Name: ws.Name, Label: ws.Name}
		if ws.Name == "" {
			m.Label = "Main workspace"
		}
		for _, p := range v.Profiles {
			m.Profiles = append(m.Profiles, awsSwitch{p, slices.Contains(on[ws.Name], p.Name)})
			m.AnyWrite = m.AnyWrite || p.Write()
		}
		v.Machines = append(v.Machines, m)
	}
	a.show(v)
}

// connection is one of the user's finished sign-ins.
func (a awsRequest) connection(id string) (awsConnection, bool) {
	all, err := a.g.aws.connections(a.r.Context(), a.ws.User)
	if err != nil {
		slog.Error("aws connections", "user", a.ws.User, "err", err)
	}
	i := slices.IndexFunc(all, func(c awsConnection) bool { return c.ID == id })
	if i < 0 {
		return awsConnection{}, false
	}
	return all[i], true
}

// connectForm is the form for one kind of sign-in, or for renewing one.
func (a awsRequest) connectForm(problem string) {
	v := awsView{Step: "connect", Kind: a.r.FormValue("kind")}
	v.Error = problem
	if id := a.r.FormValue("replaces"); id != "" {
		c, ok := a.connection(id)
		if !ok {
			a.overview("That sign-in is no longer there.", "")
			return
		}
		v.Connection, v.Kind = c, c.Kind
	}
	if v.Kind != "sso" && v.Kind != "login" && v.Kind != "key" {
		a.overview("Choose how to sign in to AWS.", "")
		return
	}
	a.show(v)
}

func (a awsRequest) connect() {
	f := a.r.PostFormValue
	after, _ := strconv.ParseInt(f("disconnect_after"), 10, 64)
	in := awsCall{Label: f("label"), Region: f("region"), DisconnectAfter: after, Replaces: f("replaces")}
	kind := f("kind")
	path := map[string]string{"sso": "/v1/connect/sso/start", "login": "/v1/connect/login/start", "key": "/v1/connect/key"}[kind]
	switch kind {
	case "sso":
		in.StartURL = f("start_url")
	case "key":
		in.KeyID, in.KeySecret = f("key_id"), f("key_secret")
	case "login":
	default:
		a.overview("Choose how to sign in to AWS.", "")
		return
	}
	out, problem := a.call(path, in)
	switch {
	case problem != "":
		a.connectForm(problem)
	case kind == "key":
		a.connected(out.Connection)
	case kind == "sso":
		a.show(awsView{Step: "approve", Pending: out.Connection, URL: out.URL, Code: out.Code})
	default:
		a.show(awsView{Step: "paste", Pending: out.Connection, URL: out.URL})
	}
}

// approve asks whether the user approved the Identity Center sign-in. The page's script asks every few seconds and
// wants JSON; without scripts it is a button.
func (a awsRequest) approve() {
	f := a.r.PostFormValue
	out, problem := a.call("/v1/connect/sso/poll", awsCall{Connection: f("connection")})
	if f("script") == "1" {
		to := ""
		if problem == "" && !out.Pending {
			to = a.connectedPath(out.Connection)
			a.log("aws-sign-in", "ok", "sso")
		}
		a.w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(a.w).Encode(map[string]any{"error": problem, "to": to})
		return
	}
	switch {
	case problem != "":
		a.overview(problem, "")
	case out.Pending:
		v := awsView{Step: "approve", Pending: f("connection"), Code: f("code")}
		if u, err := url.Parse(f("url")); err == nil && u.Scheme == "https" {
			v.URL = u.String()
		}
		v.Error = "AWS has not seen your approval yet."
		a.show(v)
	default:
		a.connected(out.Connection)
	}
}

func (a awsRequest) paste() {
	f := a.r.PostFormValue
	out, problem := a.call("/v1/connect/login/finish", awsCall{Connection: f("connection"), Code: f("code")})
	if problem != "" {
		v := awsView{Step: "paste", Pending: f("connection")}
		if u, err := url.Parse(f("url")); err == nil && u.Scheme == "https" {
			v.URL = u.String()
		}
		v.Error = problem
		a.show(v)
		return
	}
	a.connected(out.Connection)
}

// connectedPath is where to go after signing in: a new sign-in needs a profile next.
func (a awsRequest) connectedPath(id string) string {
	if c, ok := a.connection(id); ok && c.Profiles > 0 {
		return awsPath
	}
	return awsPath + "/profile?connection=" + url.QueryEscape(id)
}

func (a awsRequest) connected(id string) {
	c, _ := a.connection(id)
	a.log("aws-sign-in", "ok", c.Kind+" "+c.Identity)
	http.Redirect(a.w, a.r, a.connectedPath(id), http.StatusSeeOther) //nolint:gosec // a fixed path and an escaped id
}

func (a awsRequest) profileForm(id, account, problem string) {
	c, ok := a.connection(id)
	if !ok {
		a.overview("That sign-in is no longer there.", "")
		return
	}
	v := awsView{Step: "profile", Connection: c, Account: account}
	v.Error = problem
	if c.Kind == "sso" {
		out, p := a.call("/v1/accounts", awsCall{Connection: id, Account: account})
		if p != "" {
			a.overview(p, "")
			return
		}
		v.Accounts, v.Roles = out.Accounts, out.Roles
	}
	if have, err := a.g.aws.profiles(a.r.Context(), a.ws.User); err == nil &&
		!slices.ContainsFunc(have, func(p awsProfile) bool { return p.Name == "default" }) {
		v.Suggest = "default"
	}
	a.show(v)
}

func (a awsRequest) addProfile() {
	f := a.r.PostFormValue
	seconds, _ := strconv.ParseInt(f("duration"), 10, 64)
	in := awsCall{Connection: f("connection"), Name: f("name"), Account: f("account"), Role: f("role"), Region: f("region"), Access: f("access"), Duration: seconds}
	if _, problem := a.call("/v1/profiles", in); problem != "" {
		a.profileForm(in.Connection, in.Account, problem)
		return
	}
	a.log("aws-profile", "added", strings.TrimSpace(in.Name+" "+in.Account+" "+in.Role))
	a.overview("", "Added "+strings.TrimSpace(in.Name)+". Turn it on for a workspace below.")
}

func (a awsRequest) removeProfile() {
	name := a.r.PostFormValue("name")
	if _, err := a.g.aws.db.Exec(a.r.Context(), `DELETE FROM aws_profiles WHERE user_id = $1 AND name = $2`, a.ws.User, name); err != nil {
		a.overview(awsProblem(a.ws.User, err), "")
		return
	}
	a.log("aws-profile", "removed", name)
	a.done("Removed " + name + ". " + awsLeftover)
}

// disconnect deletes a sign-in, its secret and its profiles.
func (a awsRequest) disconnect() {
	c, ok := a.connection(a.r.PostFormValue("connection"))
	if !ok {
		a.overview("That sign-in is no longer there.", "")
		return
	}
	if _, err := a.g.aws.db.Exec(a.r.Context(), `DELETE FROM aws_connections WHERE id = $1 AND user_id = $2`, c.ID, a.ws.User); err != nil {
		a.overview(awsProblem(a.ws.User, err), "")
		return
	}
	a.log("aws-sign-in", "removed", c.Kind+" "+c.Identity)
	a.done("Removed " + c.Label + ". " + awsLeftover)
}

const awsLeftover = "Credentials a workspace already has work until they expire."

// done updates the workspaces after a change and shows how that went.
func (a awsRequest) done(notice string) {
	problems := a.g.pushAWS(a.r.Context(), a.ws.User)
	a.overview(strings.Join(problems, " "), notice)
}

// saveWorkspace sets which profiles are on for one workspace. Turning on one that can change things in AWS needs the
// box that says so: agents in the workspace get the same access.
func (a awsRequest) saveWorkspace() {
	ctx, name := a.r.Context(), a.r.PostFormValue("workspace")
	if !slices.ContainsFunc(a.machines(), func(ws *workspace) bool { return ws.Name == name }) {
		a.overview("No such workspace.", "")
		return
	}
	profiles, err := a.g.aws.profiles(ctx, a.ws.User)
	on, err2 := a.g.aws.enabled(ctx, a.ws.User)
	if err := errors.Join(err, err2); err != nil {
		a.overview(awsProblem(a.ws.User, err), "")
		return
	}
	chosen := []string{} // of those that exist; the form may be old
	for _, p := range profiles {
		if !slices.Contains(a.r.PostForm["profile"], p.Name) {
			continue
		}
		if p.Write() && !slices.Contains(on[name], p.Name) && a.r.PostFormValue("confirm") != "1" {
			a.overview("Nothing was changed. "+p.Name+" can change things in AWS: tick the box that says you agree to that.", "")
			return
		}
		chosen = append(chosen, p.Name)
	}
	if err := a.g.aws.enable(ctx, a.ws.User, name, chosen); err != nil {
		a.overview(awsProblem(a.ws.User, err), "")
		return
	}
	a.log("aws-workspace", "saved", strings.TrimSpace(awsLabel(name)+": "+strings.Join(chosen, " ")))
	notice := "Saved. In a terminal there: aws sts get-caller-identity"
	switch {
	case len(chosen) == 0:
		notice = "Saved: no AWS access from there. " + awsLeftover
	case !slices.Contains(chosen, "default"):
		notice += " --profile " + chosen[0]
	}
	a.done(notice)
}

const awsEnds = `<div class="field"><label for="ends">Sign out after</label><select id="ends" name="disconnect_after">
<option value="0">When AWS ends it</option><option value="28800">8 hours</option><option value="86400">24 hours</option>
<option value="604800">7 days</option><option value="2592000">30 days</option></select></div>`

var awsPage = template.Must(template.New("aws").Parse(pageHead + `<title>AWS · quark8s</title>
<style>` + wsTableCSS + `
.box h3{margin:0 0 8px;font-size:14px}.pill.reauth{color:var(--attention)}.pill.write{color:var(--attention)}.pill.read{color:var(--success)}
.box label.check+label.check{margin-top:4px}.wrapany{overflow-wrap:anywhere}
</style>{{.Nav}}` + settingsSide + `
<h1>AWS</h1>
{{if eq .Step "connect"}}
<section>
<h2>{{if .Connection.ID}}Sign in again: {{.Connection.Label}}{{else if eq .Kind "sso"}}Sign in with IAM Identity Center{{else if eq .Kind "login"}}Sign in with the AWS console{{else}}Add an access key{{end}}</h2>
{{if eq .Kind "login"}}<p class="desc">For an account you open at the AWS console with an IAM user or role. It needs the managed policy
<code>SignInLocalDevelopmentAccess</code>. AWS ends this sign-in after 12 hours at most.</p>
{{else if eq .Kind "key"}}<p class="desc">For an IAM user. The key stays outside your workspaces, encrypted; they get temporary credentials made from it.</p>
{{else}}<p class="desc">The sign-in your organization calls SSO or the AWS access portal.</p>{{end}}
<div class="box"><form method="post" action="/quark8s/settings/aws/connect" autocomplete="off">
<input type="hidden" name="kind" value="{{.Kind}}">
{{if .Connection.ID}}<input type="hidden" name="replaces" value="{{.Connection.ID}}">
<p class="muted wrapany">{{.Connection.KindName}}{{if .Connection.Account}}, account {{.Connection.Account}}{{else}}, {{.Connection.Identity}}{{end}}. Its profiles stay as they are.</p>
{{else}}
<div class="field"><label for="label">Name for this sign-in</label><input id="label" name="label" required maxlength="64" value="{{if eq .Kind "sso"}}Work SSO{{else if eq .Kind "login"}}AWS console{{else}}Access key{{end}}"></div>
{{if eq .Kind "sso"}}<div class="field"><label for="start">Start URL</label><input id="start" name="start_url" class="mono" type="url" required maxlength="300" placeholder="https://d-1234567890.awsapps.com/start"></div>{{end}}
<div class="field"><label for="region">{{if eq .Kind "sso"}}Region of IAM Identity Center{{else}}Region{{end}}</label><input id="region" name="region" class="mono" required maxlength="32" value="us-east-1"></div>
{{end}}
{{if eq .Kind "key"}}<div class="field"><label for="kid">Access key ID</label><input id="kid" name="key_id" class="mono" required maxlength="20" placeholder="AKIA…"></div>
<div class="field"><label for="ksec">Secret access key</label><input id="ksec" name="key_secret" type="password" required maxlength="40" autocomplete="off"></div>{{end}}
` + awsEnds + `
<button class="btn primary">{{if eq .Kind "key"}}Save{{else}}Continue{{end}}</button> <a class="btn" href="/quark8s/settings/aws">Cancel</a></form></div>
</section>

{{else if eq .Step "approve"}}
<section>
<h2>Approve it at AWS</h2>
<div class="box">
<p>Open AWS, check that it shows this code, and approve <b>quark8s</b>:</p>
<p class="mono" style="font-size:24px;margin:8px 0 16px">{{.Code}}</p>
<div class="row"><a class="btn primary" href="{{.URL}}" target="_blank" rel="noopener noreferrer" aria-label="Open AWS (opens in a new tab)">Open AWS <span aria-hidden="true">↗</span></a>
<form class="inline" id="approve" method="post" action="/quark8s/settings/aws/approve"><input type="hidden" name="connection" value="{{.Pending}}">
<input type="hidden" name="url" value="{{.URL}}"><input type="hidden" name="code" value="{{.Code}}"><button class="btn">I approved it</button></form>
<a class="btn" href="/quark8s/settings/aws">Cancel</a></div>
<p class="muted" id="wait" role="status">This page continues by itself once you have.</p></div>
<script>
const form=document.getElementById('approve'),wait=document.getElementById('wait');
const ask=async()=>{const body=new URLSearchParams(new FormData(form));body.set('script','1');
try{const a=await(await fetch(form.action,{method:'POST',body})).json();
if(a.error){wait.textContent=a.error;return}
if(a.to){location.href=a.to;return}}catch(e){}
setTimeout(ask,4000)};setTimeout(ask,4000);
</script>
</section>

{{else if eq .Step "paste"}}
<section>
<h2>Sign in at AWS</h2>
<div class="box">
<ol><li>Open AWS and sign in, or choose the session to use.</li><li>Copy the code AWS shows at the end.</li><li>Paste it here.</li></ol>
<p>{{if .URL}}<a class="btn primary" href="{{.URL}}" target="_blank" rel="noopener noreferrer" aria-label="Open AWS (opens in a new tab)">Open AWS <span aria-hidden="true">↗</span></a>{{end}}</p>
<form method="post" action="/quark8s/settings/aws/paste" autocomplete="off"><input type="hidden" name="connection" value="{{.Pending}}"><input type="hidden" name="url" value="{{.URL}}">
<div class="field"><label for="code">Code from AWS</label><textarea id="code" name="code" class="mono" required maxlength="8192" rows="4"></textarea></div>
<button class="btn primary">Finish</button> <a class="btn" href="/quark8s/settings/aws">Cancel</a></form></div>
</section>

{{else if eq .Step "profile"}}
<section>
<h2>New profile from {{.Connection.Label}}</h2>
<p class="desc">A profile is one role in one account. Workspaces use it as <code>aws --profile name</code>, or without a flag when it is named <code>default</code>.</p>
<div class="box">
{{if and (eq .Connection.Kind "sso") (not .Account)}}
{{if .Accounts}}<form method="get" action="/quark8s/settings/aws/profile"><input type="hidden" name="connection" value="{{.Connection.ID}}">
<div class="field"><label for="acct">Account</label><select id="acct" name="account" required>{{range .Accounts}}<option value="{{.ID}}">{{.Name}} ({{.ID}})</option>{{end}}</select></div>
<button class="btn primary">Continue</button> <a class="btn" href="/quark8s/settings/aws">Cancel</a></form>
{{else}}<p>This sign-in reaches no account that quark8s may use. Ask an admin.</p><a class="btn" href="/quark8s/settings/aws">Back</a>{{end}}
{{else}}<form method="post" action="/quark8s/settings/aws/profile" autocomplete="off"><input type="hidden" name="connection" value="{{.Connection.ID}}">
{{if eq .Connection.Kind "sso"}}<input type="hidden" name="account" value="{{.Account}}"><input type="hidden" name="access" value="read">
<div class="field"><label for="role">Permission set in {{.Account}}</label><select id="role" name="role" required>{{range .Roles}}<option value="{{.Name}}"{{if eq .Access "read"}} selected{{end}}>{{.Name}}{{if eq .Access "read"}} (read-only){{end}}</option>{{end}}</select></div>
{{else}}
<div class="field"><label for="role">Role to assume (optional)</label><input id="role" name="role" class="mono" maxlength="600" placeholder="arn:aws:iam::123456789012:role/name">
<p class="muted small">Without one, the profile is <span class="mono wrapany">{{.Connection.Identity}}</span>.</p></div>
<div class="field"><label for="access">Access</label><select id="access" name="access">
<option value="read">Read-only</option><option value="write">Everything the {{if eq .Connection.Kind "key"}}key{{else}}sign-in{{end}} or role allows</option></select>
{{if eq .Connection.Kind "login"}}<p class="muted small">Read-only needs a role: AWS cannot limit the sign-in itself.</p>{{end}}</div>
<div class="field"><label for="dur">Credentials last</label><select id="dur" name="duration"><option value="0">As long as AWS allows</option>
{{if eq .Connection.Kind "key"}}<option value="43200">12 hours</option><option value="14400">4 hours</option>{{end}}<option value="3600">1 hour</option><option value="900">15 minutes</option></select>
<p class="muted small">{{if eq .Connection.Kind "key"}}At most 36 hours for the key itself and 12 for a role.{{else}}With a role, at most an hour; the sign-in itself always gives 15 minutes.{{end}}
They are renewed when used. This is how long they work after you turn the profile off.</p></div>
{{end}}
<div class="field"><label for="name">Profile name</label><input id="name" name="name" class="mono" required maxlength="32" pattern="[a-z0-9][a-z0-9_\-]*" value="{{.Suggest}}" placeholder="prod-read"></div>
<div class="field"><label for="region">Region</label><input id="region" name="region" class="mono" required maxlength="32" value="{{.Connection.Region}}"></div>
<button class="btn primary">Add profile</button> <a class="btn" href="/quark8s/settings/aws">Cancel</a></form>{{end}}
</div></section>

{{else}}
<p class="desc">Use the <code>aws</code> command line and AWS SDKs in your workspaces. You sign in here; workspaces only get temporary credentials,
for the profiles you turn on. They stop when you have not opened quark8s for a day.</p>

<section id="sign-ins">
<h2>Sign-ins</h2>
{{if .Connections}}<div class="box"><table class="ws">
<thead><tr><th scope="col">Sign-in</th><th scope="col">Status</th><th scope="col" class="act">Actions</th></tr></thead><tbody>
{{range .Connections}}<tr><td><b>{{.Label}}</b> <span class="muted small">{{.KindName}}</span><br><span class="mono muted wrapany">{{.Identity}}</span></td>
<td>{{if eq .Status "ok"}}<span class="pill ready">Signed in</span>{{if not .Ends.IsZero}}<br><span class="muted small nw">until {{.Ends.UTC.Format "2006-01-02 15:04 UTC"}}</span>{{end}}{{else}}<span class="pill reauth">Sign in again</span>{{end}}</td>
<td class="act">{{if eq .Status "ok"}}<a class="btn primary" href="/quark8s/settings/aws/profile?connection={{.ID}}">Add profile</a> {{end}}
<a class="btn{{if ne .Status "ok"}} primary{{end}}" href="/quark8s/settings/aws/connect?replaces={{.ID}}">Sign in again</a>
<form class="inline" method="post" action="/quark8s/settings/aws/disconnect"><input type="hidden" name="connection" value="{{.ID}}">
<button class="btn danger" onclick="return confirm('Remove this sign-in and its {{.Profiles}} profile(s)?')">Remove</button></form></td></tr>
{{end}}</tbody></table></div>{{end}}
<div class="box"><h3>{{if .Connections}}Add another{{else}}Sign in to AWS with{{end}}</h3><div class="row">
<a class="btn{{if not .Connections}} primary{{end}}" href="/quark8s/settings/aws/connect?kind=sso">IAM Identity Center</a>
<a class="btn" href="/quark8s/settings/aws/connect?kind=login">AWS console sign-in</a>
<a class="btn" href="/quark8s/settings/aws/connect?kind=key">Access key</a></div></div>
</section>

{{if .Connections}}<section id="profiles">
<h2>Profiles</h2>
{{if .Profiles}}<div class="box"><table class="ws">
<thead><tr><th scope="col">Name</th><th scope="col">Account and role</th><th scope="col">Access</th><th scope="col" class="act">Actions</th></tr></thead><tbody>
{{range .Profiles}}<tr><td class="mono"><b>{{.Name}}</b><br><span class="muted">{{.Region}}</span></td>
<td><span class="mono">{{.Account}}</span><br><span class="muted small wrapany">{{or .Role "the signed-in identity"}} · {{.Label}}</span></td>
<td><span class="pill {{.Access}}">{{if .Write}}Can make changes{{else}}Read-only{{end}}</span><br><span class="muted small">{{.Lasts}}</span></td>
<td class="act"><form class="inline" method="post" action="/quark8s/settings/aws/profile/remove"><input type="hidden" name="name" value="{{.Name}}"><button class="btn danger">Remove</button></form></td></tr>
{{end}}</tbody></table></div>
{{else}}<div class="box muted">None yet. Add one from a sign-in above.</div>{{end}}
</section>{{end}}

{{if .Profiles}}<section id="workspaces">
<h2>Workspaces</h2>
<p class="desc">A profile works only in the workspaces it is on for. Anything running there can use it, coding agents included.</p>
{{range .Machines}}<div class="box"><form method="post" action="/quark8s/settings/aws/workspace#workspaces"><input type="hidden" name="workspace" value="{{.Name}}">
<h3>{{.Label}}</h3>
{{range .Profiles}}<label class="check"><input type="checkbox" name="profile" value="{{.Name}}"{{if .On}} checked{{end}}> <span class="mono">{{.Name}}</span> <span class="pill {{.Access}}">{{if .Write}}Can make changes{{else}}Read-only{{end}}</span></label>
{{end}}{{if .AnyWrite}}<label class="check" style="margin-top:12px"><input type="checkbox" name="confirm" value="1"> Agents in this workspace may change things in AWS with the profiles marked so.</label>{{end}}
<p style="margin:12px 0 0"><button class="btn primary">Save</button></p></form></div>{{end}}
</section>{{end}}
{{end}}
</div></div>` + pageEnd))
