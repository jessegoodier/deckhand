package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestBobLicenseAgreed(t *testing.T) {
	for _, c := range []struct {
		accept, shown string
		want          bool
	}{
		{"yes", bobLicense, true},
		{"", bobLicense, false}, // box not ticked
		{"no", bobLicense, false},
		{"yes", "", false},
		{"yes", strings.Repeat("0", 64), false}, // another version's text
	} {
		if got := bobLicenseAgreed(c.accept, c.shown); got != c.want {
			t.Errorf("%q %q: %v", c.accept, c.shown, got)
		}
	}
}

func TestAcceptBobLicense(t *testing.T) {
	const email, origin = "jane.doe@example.org", "https://t4.example"
	reg, prov := newMemRegistry(map[string]string{email: "jane-doe"}), &fakeProv{}
	g := newGateway("X-Forwarded-Email", reg, prov, 8080, &routerDialer{})
	post := func(origin string, v url.Values) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, bobLicensePath, strings.NewReader(v.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Host = "t4.example"
		r.Header.Set("X-Forwarded-Email", email)
		r.Header.Set("Origin", origin)
		w := httptest.NewRecorder()
		g.ServeHTTP(w, r)
		return w
	}
	agree := url.Values{"accept": {"yes"}, "license": {bobLicense}}
	if w := post(origin, agree); w.Code != http.StatusForbidden {
		t.Fatalf("accepted where Bob is off: %d", w.Code)
	}
	g.bob = &memAPIKeys{keys: map[string]string{}}

	// The page links each of IBM's files, and the links work. The box starts unticked.
	page := onboardReq(g, http.MethodGet, aiPath, email, "").Body.String()
	for _, f := range []string{"license.txt", "non_ibm_license.txt", "notices.txt"} {
		link := "/deckhand/" + bobLicenseDir + f
		w := onboardReq(g, http.MethodGet, link, email, "")
		if !strings.Contains(page, `href="`+link+`"`) || w.Code != http.StatusOK || w.Body.Len() < 1000 ||
			w.Header().Get("Content-Type") != "text/plain; charset=utf-8" {
			t.Errorf("%s: %d %v, %d bytes", link, w.Code, w.Header(), w.Body.Len())
		}
	}
	if !strings.Contains(page, `<input type="checkbox" name="accept" value="yes" required>`) {
		t.Error("no unticked box")
	}

	// Saving a key accepts nothing, and neither does a form without the ticked box or from elsewhere.
	bobForm(g, email, origin, url.Values{"key": {"bob_live_0123456789abcdef"}})
	post(origin, url.Values{"license": {bobLicense}})
	if w := post("https://evil.example", agree); w.Code != http.StatusForbidden {
		t.Errorf("cross-origin: %d", w.Code)
	}
	if !reg.ws[email].BobLicenseAccepted.IsZero() || len(prov.bobRefs) != 0 {
		t.Fatal("accepted without the user")
	}

	w := post(origin, agree)
	if !strings.Contains(w.Body.String(), "Accepted. Bob in your workspace") || strings.Contains(w.Body.String(), `name="accept"`) ||
		reg.ws[email].BobLicenseAccepted.IsZero() || len(prov.bobRefs) != 1 || prov.bobRefs[0] != reg.ws[email].Ref {
		t.Fatalf("%v %s", prov.bobRefs, w.Body)
	}
	if e := reg.logs[len(reg.logs)-1]; e.Action != "bob-license" || e.Result != "accepted" || !strings.Contains(e.Detail, bobLicense) {
		t.Errorf("log %+v", e)
	}
	prov.bobErr = errors.New("HTTP 404")
	if w := post(origin, agree); !strings.Contains(w.Body.String(), "could not be told yet") {
		t.Errorf("failed push: %s", w.Body)
	}
}

// The page reloads itself while a workspace is created or updated: that must not untick the box, nor reload a POST's URL,
// which has no page.
func TestBobLicenseWhilePageRefreshes(t *testing.T) {
	const email = "jane.doe@example.org"
	reg := newMemRegistry(map[string]string{email: "jane-doe"})
	g := newGateway("X-Forwarded-Email", reg, &fakeProv{}, 8080, &routerDialer{})
	g.bob = &memAPIKeys{keys: map[string]string{}}
	reg.ws[email].Status = statusCreating
	page := onboardReq(g, http.MethodGet, aiPath, email, "").Body.String()
	if !strings.Contains(page, `http-equiv="refresh" content="3">`) || strings.Contains(page, `name="accept"`) || !strings.Contains(page, "once your workspace is ready") {
		t.Errorf("creating: %s", page)
	}
	page = onboardReq(g, http.MethodPost, bobLicensePath, email, "https://t4.example").Body.String()
	if !strings.Contains(page, `content="3;url=/deckhand/settings/ai-providers"`) {
		t.Errorf("reloads the form's URL: %s", page)
	}
}

// Workspaces that missed the push get it on their next traffic, once; nobody else's Bob is touched.
func TestRefreshBobLicense(t *testing.T) {
	prov := &fakeProv{}
	g := newGateway("X-Forwarded-Email", newMemRegistry(nil), prov, 8080, &routerDialer{})
	g.refreshBobLicense(&workspace{User: "joe", Ref: actorRef{"acme-u-joe", actorName}})
	if len(prov.bobRefs) != 0 {
		t.Fatal("pushed without an acceptance")
	}
	ws := &workspace{User: "jane", Ref: actorRef{"acme-u-jane", actorName}, BobLicenseAccepted: time.Now()}
	g.refreshBobLicense(ws)
	g.refreshBobLicense(ws)
	if len(prov.bobRefs) != 1 {
		t.Fatalf("pushed %v", prov.bobRefs)
	}
	g.bobLicenseNext[ws.Ref] = time.Time{} // later, or another replica
	prov.bobErr = errors.New("HTTP 404")
	g.refreshBobLicense(ws)
	if next := time.Until(g.bobLicenseNext[ws.Ref]); len(prov.bobRefs) != 2 || next > bobLicenseRetry {
		t.Errorf("after a failure: %d pushes, next in %v", len(prov.bobRefs), next)
	}
}

func TestProvisionPassesOnBobLicense(t *testing.T) {
	prov := &fakeProv{}
	g := newGateway("X-Forwarded-Email", newMemRegistry(map[string]string{"jane@x.com": "jane"}), prov, 8080, &routerDialer{})
	owner, _ := g.reg.Lookup(context.Background(), "jane@x.com")
	extra := &workspace{User: "jane", Name: "lab", Ref: actorRef{owner.Ref.atespace, "lab"}}
	g.provision("jane@x.com", owner)
	g.provisionExtra(owner, extra)
	if len(prov.bobRefs) != 0 {
		t.Fatal("pushed without an acceptance")
	}
	owner.BobLicenseAccepted = time.Now()
	g.provision("jane@x.com", owner)
	g.provisionExtra(owner, extra)
	if len(prov.bobRefs) != 2 || prov.bobRefs[0] != owner.Ref || prov.bobRefs[1] != extra.Ref {
		t.Fatalf("pushed %v", prov.bobRefs)
	}
}
