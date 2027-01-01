package main

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"shared/db/dbtest"
	"shared/sealed"
)

func TestProviderSettings(t *testing.T) {
	const email = "jane@example.org"
	reg := newMemRegistry(map[string]string{email: "jane"})
	g := newGateway("X-Forwarded-Email", reg, &fakeProv{}, 8080, &routerDialer{})
	get := func(path, groups string) string {
		t.Helper()
		w := onboardReqGroups(g, http.MethodGet, path, email, "", groups)
		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "</html>") {
			t.Fatalf("incomplete page %s (%d)", path, w.Code)
		}
		return w.Body.String()
	}
	if !strings.Contains(get(aiPath, ""), "No AI providers") {
		t.Error("missing provider empty state")
	}
	store := &memAPIKeys{keys: map[string]string{}}
	g.anthropic, g.openai, g.kiro, g.bob, g.openrouter = store, store, store, store, store
	reg.ws[email].OpenRouterKeySaved = time.Now()
	for _, path := range []string{settingsPath, advancedPath} {
		body := get(path, defaultAdminGroups)
		if !strings.Contains(body, `href="`+aiPath+`"`) || strings.Contains(body, `name="key"`) {
			t.Errorf("%s should link to AI Providers without key forms", path)
		}
	}
	body := get(aiPath, "deckhand_users")
	if !strings.Contains(body, "1 of 5 saved") || strings.Contains(body, advancedPath) || strings.Contains(body, awsPath) {
		t.Error("unexpected provider status or privileged links")
	}
	for _, id := range []string{"anthropic", "openai", "openrouter", "kiro", "bob"} {
		if strings.Count(body, `id="`+id+`"`) != 1 || strings.Count(body, `id="`+id+`key"`) != 1 {
			t.Errorf("expected one %s card and key field", id)
		}
	}
	g.aws = &awsAccess{}
	g.awsGroups = parseAdminGroups("aws_users")
	for _, groups := range []string{"", defaultAdminGroups, awsUser} {
		body := get(cloudPath, groups)
		if strings.Count(body, "Coming soon") != 2 || strings.Contains(body, awsPath) != (groups == awsUser) {
			t.Errorf("unexpected AWS navigation for %q", groups)
		}
	}
}

func TestProviderChecks(t *testing.T) {
	g := &gateway{}
	for id, host := range map[string]string{"anthropic": "api.anthropic.com", "openai": "api.openai.com", "openrouter": "openrouter.ai", "bob": "api.us-east.bob.ibm.com", "kiro": "runtime.us-east-1.kiro.dev"} {
		probe := g.probes()[id]
		for _, code := range []int{200, 302, 401, 403, 500} {
			calls := 0
			notice, problem := probe.check(t.Context(), []byte("synthetic"), roundTripFunc(func(r *http.Request) (*http.Response, error) {
				calls++
				if r.URL.Scheme != "https" || r.URL.Host != host || r.Method != "GET" {
					t.Fatalf("unexpected destination for %s", id)
				}
				auth, key := r.Header.Get("Authorization"), r.Header.Get("x-api-key")
				switch id {
				case "anthropic":
					if key != "synthetic" || auth != "" {
						t.Error("wrong Anthropic headers")
					}
				case "bob", "kiro":
					if auth != "" || key != "" {
						t.Error("reachability probe sent a key")
					}
				default:
					if auth != "Bearer synthetic" || key != "" {
						t.Error("wrong bearer headers")
					}
				}
				return &http.Response{StatusCode: code, Header: http.Header{"Location": {"https://elsewhere.invalid/"}}}, nil
			}))
			if calls != 1 || (notice != "") != (code == 200 || probe.reachabilityOnly) || (problem == "") != (notice != "") || strings.Contains(notice+problem, "synthetic") {
				t.Errorf("%s %d: %q %q", id, code, notice, problem)
			}
		}
	}
}

func TestKeyActivityAndRotation(t *testing.T) {
	reg := testRegistry(t)
	seedUser(t, reg.db, "jane")
	g := &gateway{reg: reg}
	keys := &pgAPIKeys{kind: sealed.OpenAIKey, db: reg.db, box: testBox(t)}
	save := func(key string) {
		if err := keys.SaveKey(t.Context(), "jane", key); err != nil {
			t.Fatal(err)
		}
		if len(g.keyActivity("jane")) != 0 {
			t.Fatal("new key inherited usage")
		}
	}
	save("first")
	dbtest.Exec(t, reg.db, `UPDATE api_keys SET last_used=now() WHERE user_id='jane'`)
	if g.keyActivity("jane")["openai"].IsZero() || len(g.keyActivity("someone-else")) != 0 {
		t.Fatal("usage must belong to the signed-in user")
	}
	save("replacement")
}

func TestDashboardChecklist(t *testing.T) {
	const email = "jane@example.org"
	reg := newMemRegistry(map[string]string{email: "jane"})
	g := newGateway("X-Forwarded-Email", reg, &fakeProv{}, 8080, &routerDialer{})
	get := func() string { return onboardReqGroups(g, "GET", dashboardPath, email, "", "").Body.String() }
	if body := get(); !strings.Contains(body, "Finish setup") || !strings.Contains(body, "1 of 1 ready") {
		t.Error("missing setup guidance or readiness")
	}
	reg.ws[email].GitName, reg.ws[email].GitEmail = "Jane", email
	if strings.Contains(get(), "Finish setup") {
		t.Error("completed setup should disappear")
	}
}
