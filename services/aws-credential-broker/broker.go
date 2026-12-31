package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sync"
	"time"
)

// broker hands workspaces temporary credentials for the profiles their user turned on.
type broker struct {
	auth  verifier
	store *store
	aws   *awsAPI
	rules policy
	now   func() time.Time

	refreshing keyed // one refresh per connection in this process
	minting    keyed // one mint per cache key

	mu    sync.Mutex
	cache map[string]cached
	wg    sync.WaitGroup // refreshes; waited for on shutdown, as a spent refresh token's successor must be stored
}

type cached struct {
	creds awsCreds
	until time.Time // hand out this long
}

const (
	leaseFor  = 45 * time.Second
	pollEvery = 200 * time.Millisecond
)

func (b *broker) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	mux.HandleFunc("GET /credentials/{profile}", b.serveCredentials)
	return mux
}

// serveCredentials answers in the AWS CLI's credential_process format. Errors are text for the person at the terminal.
func (b *broker) serveCredentials(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	id, err := b.auth.verify(r.Context(), bearer(r))
	if err != nil {
		slog.Warn("bad actor token", "err", err)
		http.Error(w, "not a deckhand workspace", http.StatusUnauthorized)
		return
	}
	name := r.PathValue("profile")
	log := slog.With("user", id.User, "actor", id.Actor)
	if !profileName.MatchString(name) {
		http.Error(w, "bad profile name", http.StatusBadRequest)
		return
	}
	c, err := b.credentials(r.Context(), id, name)
	var no denied
	switch {
	case errors.As(err, &no):
		log.Warn("credentials refused", "profile", name, "why", string(no))
		http.Error(w, string(no), http.StatusForbidden)
	case err != nil:
		log.Error("credentials", "profile", name, "err", err)
		http.Error(w, "AWS could not be reached; try again", http.StatusBadGateway)
	default:
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"Version": 1, "AccessKeyId": c.KeyID, "SecretAccessKey": c.Secret,
			"SessionToken": c.Token, "Expiration": c.Expires.UTC().Format(time.RFC3339)})
	}
}

// credentials asks every rule on every request, so turning a profile off, leaving the group or a stale sign-in stops new
// credentials at once, also ones that are cached. What was handed out before works until it expires.
func (b *broker) credentials(ctx context.Context, id identity, name string) (awsCreds, error) {
	r, err := b.store.request(ctx, id, name)
	if errors.Is(err, errNotFound) {
		return awsCreds{}, deny("the AWS profile %s is not on for this workspace; see /deckhand/settings/aws", name)
	}
	if err != nil {
		return awsCreds{}, err
	}
	now := b.now()
	if err := errors.Join(b.rules.mayUseAWS(r.user, now), mayUseConnection(r.conn, now), b.rules.mayUseAccount(r.profile.Account)); err != nil {
		return awsCreds{}, firstDenied(err)
	}
	// The operator may have changed what counts as reading since the user agreed to this profile.
	if got, err := b.rules.accessOf(r.conn.Kind, r.profile.Role, r.profile.Access); err != nil || got != r.profile.Access {
		return awsCreds{}, deny("what the profile %s may do has changed; remove it and add it again", name)
	}
	key := fmt.Sprintf("%s|%s|%s|%s|%s|%d", r.conn.ID, r.conn.Identity, r.profile.Account, r.profile.Role, r.profile.Access, r.profile.Duration)
	defer b.minting.lock(key)()
	if c, ok := b.cached(key, now, r.conn.DisconnectAt); ok {
		slog.Info("credentials", "user", id.User, "actor", id.Actor, "profile", name, "cached", true, "expires", c.Expires)
		return c, nil
	}
	c, err := b.mint(ctx, r)
	if errors.Is(err, errEnded) {
		slog.Warn("sign-in ended", "user", id.User, "kind", r.conn.Kind, "why", err)
		return awsCreds{}, deny("the AWS sign-in %q has ended; %s", r.conn.Label, signInAgain)
	}
	if err != nil {
		return awsCreds{}, err
	}
	slog.Info("credentials", "user", id.User, "actor", id.Actor, "profile", name, "account", r.profile.Account, "access", r.profile.Access, "expires", c.Expires)
	where := r.workspace
	if where == "" {
		where = "main"
	}
	detail := fmt.Sprintf("%s in %s: %s %s, %s, until %s", name, where, r.profile.Account, r.profile.Role, r.profile.Access, c.Expires.UTC().Format("2006-01-02 15:04Z"))
	if err := b.store.audit(ctx, id.User, r.email, detail, id); err != nil {
		return awsCreds{}, fmt.Errorf("request log: %w", err) // no record, no credentials
	}
	b.keep(key, c, now) // only once logged: the cache is not logged again
	return c, nil
}

// firstDenied is the first refusal of several, to show one at a time.
func firstDenied(err error) error {
	var d denied
	if errors.As(err, &d) {
		return d
	}
	return err
}

// mint gets new credentials from AWS for a request that passed every rule.
func (b *broker) mint(ctx context.Context, r request) (awsCreds, error) {
	c, err := b.fresh(ctx, r.conn)
	if err != nil {
		return awsCreds{}, err
	}
	p, now := r.profile, b.now()
	d := ttl(maxTTL(c.Kind, p.Role), p.Duration, c.DisconnectAt, now)
	var out awsCreds
	switch {
	case c.Kind == kindSSO:
		out, err = b.aws.ssoCredentials(ctx, c.Region, c.secret.AccessToken, p.Account, p.Role)
	case c.Kind == kindLogin && c.secret.Creds == nil:
		err = errEnded
	case c.Kind == kindLogin && p.Role == "":
		out = *c.secret.Creds
	case c.Kind == kindLogin:
		out, err = b.aws.assume(ctx, c.Region, *c.secret.Creds, p.Role, c.User, p.Access, d)
	case c.Kind == kindKey && p.Role != "":
		out, err = b.aws.assume(ctx, c.Region, c.secret.key(), p.Role, c.User, p.Access, d)
	case c.Kind == kindKey && p.Access == accessRead:
		out, err = b.aws.limitedKeySession(ctx, c.Region, c.secret.key(), partitionOf(c.Identity), c.User, p.Access, d)
	case c.Kind == kindKey:
		out, err = b.aws.keySession(ctx, c.Region, c.secret.key(), d)
	default:
		err = deny("unknown kind of sign-in")
	}
	if errors.Is(err, errEnded) {
		b.end(c)
	}
	return out, err
}

func (s secret) key() awsCreds { return awsCreds{KeyID: s.KeyID, Secret: s.KeySecret} }

func partitionOf(arn string) string {
	if m := identityARN.FindStringSubmatch(arn); m != nil {
		return m[1]
	}
	return "aws"
}

// end marks a sign-in AWS no longer accepts. Not the caller's context: it must be recorded even if they left.
func (b *broker) end(c connection) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := b.store.end(ctx, c); err != nil {
		slog.Error("end sign-in", "user", c.User, "err", err)
	}
}

// ---- Cache: a loop of aws commands must not be a loop of STS calls

func (b *broker) cached(key string, now, disconnectAt time.Time) (awsCreds, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	c, ok := b.cache[key]
	// A user who shortened their sign-in must not get credentials that outlive it, beyond AWS's 15 minutes.
	outlives := !disconnectAt.IsZero() && c.creds.Expires.After(disconnectAt.Add(minTTL))
	return c.creds, ok && now.Before(c.until) && !outlives
}

func (b *broker) keep(key string, c awsCreds, now time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.cache == nil {
		b.cache = map[string]cached{}
	}
	for k, v := range b.cache {
		if !now.Before(v.until) {
			delete(b.cache, k)
		}
	}
	// Renew before SDKs want to: they refresh with 15 minutes left. Short-lived ones at half their life.
	left := c.Expires.Sub(now)
	b.cache[key] = cached{c, c.Expires.Add(-min(20*time.Minute, left/2))}
}

// ---- Refresh tokens

// fresh is the connection with a token or credentials that will last a few minutes, renewed with AWS if needed.
// Refresh tokens can be single-use: one refresh per version across all replicas, by a lease in the database.
func (b *broker) fresh(ctx context.Context, c connection) (connection, error) {
	if !b.needsRefresh(c) {
		return c, nil
	}
	b.wg.Add(1)
	defer b.wg.Done()
	defer b.refreshing.lock(c.ID)()
	// Detached from the request: once AWS has the old refresh token, the new one must be stored even if the caller left.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), leaseFor)
	defer cancel()
	for {
		c, err := b.store.connection(ctx, c.User, c.ID)
		if err != nil {
			return c, err
		}
		if c.Status != statusOK {
			return c, errEnded
		}
		if !b.needsRefresh(c) { // someone else did it
			return c, nil
		}
		mine, err := b.store.lease(ctx, c, b.now().Add(leaseFor))
		if err != nil {
			return c, err
		}
		if mine {
			return b.refresh(ctx, c)
		}
		select {
		case <-ctx.Done():
			return c, ctx.Err()
		case <-time.After(pollEvery):
		}
	}
}

func (b *broker) needsRefresh(c connection) bool {
	left := c.secret.Expires.Sub(b.now())
	switch c.Kind {
	case kindSSO:
		return left < 5*time.Minute
	case kindLogin:
		return left < 8*time.Minute // of 15: a command that starts now has time to finish
	}
	return false
}

func (b *broker) refresh(ctx context.Context, c connection) (connection, error) {
	var err error
	if c.Kind == kindSSO {
		c.secret, err = b.aws.refreshSSO(ctx, c.Region, c.secret, b.now())
	} else {
		c.secret, err = b.aws.refreshLogin(ctx, c.Region, c.secret, b.now())
	}
	if errors.Is(err, errEnded) {
		b.end(c)
		return c, err
	}
	if err != nil {
		return c, err // the lease runs out by itself
	}
	for try := 1; ; try++ {
		if err = b.store.saveRefreshed(ctx, c); err == nil {
			slog.Info("refreshed", "user", c.User, "kind", c.Kind)
			return c, nil
		}
		slog.Error("store refreshed sign-in", "user", c.User, "try", try, "err", err)
		select {
		case <-ctx.Done():
			return c, err
		case <-time.After(time.Duration(try) * pollEvery):
		}
	}
}

// keyed is a mutex per key.
type keyed struct {
	mu sync.Mutex
	m  map[string]*entry
}

type entry struct {
	mu   sync.Mutex
	uses int
}

func (k *keyed) lock(key string) (unlock func()) {
	k.mu.Lock()
	if k.m == nil {
		k.m = map[string]*entry{}
	}
	e := k.m[key]
	if e == nil {
		e = &entry{}
		k.m[key] = e
	}
	e.uses++
	k.mu.Unlock()
	e.mu.Lock()
	return func() {
		e.mu.Unlock()
		k.mu.Lock()
		defer k.mu.Unlock()
		if e.uses--; e.uses == 0 {
			delete(k.m, key)
		}
	}
}
