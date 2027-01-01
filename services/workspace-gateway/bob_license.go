package main

// IBM's license for Bob, accepted on /deckhand/settings/ai-providers (POST /deckhand/bob/license) instead of in the workspace. The page
// links the files Bob's own prompt names, copied from the @ibm/bob package the images install (scripts/bob-license.py).
//
// Only the user's own ticked box counts: saving a key, an image default or an admin never accepts for them. The acceptance is
// stored per license text (bob_licenses) and passed to the user's workspaces, where workspace-pairing records it in Bob's
// settings as Bob would. Someone who doesn't accept here is asked by Bob, as before.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"log/slog"
	"net/http"
	"time"
)

const (
	bobLicensePath = platformPath + "/bob/license"
	bobLicenseDir  = "static/vendor/bob-license/" // in productAssets, so also under /deckhand/
	// How long a replica waits before it passes an acceptance to the same workspace again.
	bobLicenseResend = 24 * time.Hour
	bobLicenseRetry  = 10 * time.Minute // after a failure: an older image has no endpoint for it until it is updated
)

// bobLicense identifies the license text shown: license.txt's SHA-256. Another text has to be accepted again.
var bobLicense = func() string {
	b, err := productAssets.ReadFile(bobLicenseDir + "license.txt")
	if err != nil {
		panic(err) // embedded at build time
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}()

// bobLicenseAgreed reports whether the form accepts the license this gateway shows: the box is ticked, and the page
// showed the same text (not that of an older or newer gateway).
func bobLicenseAgreed(accept, shown string) bool {
	return accept == "yes" && shown == bobLicense
}

func (g *gateway) acceptBobLicense(w http.ResponseWriter, r *http.Request, email string) {
	ctx := r.Context()
	ws, err := g.reg.Lookup(ctx, email)
	if err != nil || ws == nil {
		g.render(w, email, ws, lookupMsg(err, "You don't have a workspace yet."))
		return
	}
	if !bobLicenseAgreed(r.PostFormValue("accept"), r.PostFormValue("license")) {
		g.render(w, email, ws, "Tick the box to accept the IBM license agreement shown here.")
		return
	}
	e := requestLog{User: ws.User, Email: email, Action: "bob-license", Result: "accepted", Ref: ws.Ref, Detail: "license.txt sha256 " + bobLicense}
	now := time.Now()
	if err := g.reg.AcceptBobLicense(ctx, ws.User, bobLicense, now); err != nil {
		slog.Error("bob license", "user", ws.User, "err", err)
		e.Result, e.Detail = "failed", err.Error()
		g.log(e)
		g.render(w, email, ws, "Saving failed. Try again.")
		return
	}
	g.log(e)
	if ws.BobLicenseAccepted.IsZero() {
		ws.BobLicenseAccepted = now
	}
	notice := "Accepted. Bob in your workspace won't ask again. If Bob is already running, restart it."
	if ws.Status != statusReady {
		notice = "Accepted. Your workspace gets it once it is ready."
	} else if err := g.pushBobLicense(ctx, ws.Ref); err != nil {
		notice = "Accepted, but your workspace could not be told yet. That is retried while you use it; a workspace on an older " +
			"version has to be updated from the dashboard first."
	}
	for _, x := range g.extras(ctx, ws) { // running ones only: a push would resume a paused one, which gets it on its next visit
		if x.Status != statusReady || g.actorRunning == nil {
			continue
		}
		if running, err := g.actorRunning(ctx, x.Ref); err == nil && running {
			_ = g.pushBobLicense(ctx, x.Ref) // logged there, and retried by refreshBobLicense
		}
	}
	g.renderNotice(w, email, ws, "", notice)
}

// pushBobLicense tells the workspace at ref that its user accepted the license. Call it only when they did.
func (g *gateway) pushBobLicense(ctx context.Context, ref actorRef) error {
	err := g.prov.BobLicense(ctx, ref)
	next := bobLicenseResend
	if err != nil {
		slog.Warn("bob license", "ref", ref.atespace+"/"+ref.name, "err", err)
		next = bobLicenseRetry
	}
	g.mu.Lock()
	g.bobLicenseNext[ref] = time.Now().Add(next)
	g.mu.Unlock()
	return err
}

// refreshBobLicense runs on workspace traffic, for workspaces that missed the push: paused, updating or on an older
// image when their user accepted.
func (g *gateway) refreshBobLicense(ws *workspace) {
	if ws.BobLicenseAccepted.IsZero() {
		return
	}
	g.mu.Lock()
	due := time.Now().After(g.bobLicenseNext[ws.Ref])
	if due {
		g.bobLicenseNext[ws.Ref] = time.Now().Add(bobLicenseRetry) // one push at a time
	}
	g.mu.Unlock()
	if !due {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_ = g.pushBobLicense(ctx, ws.Ref)
}
