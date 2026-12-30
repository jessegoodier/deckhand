package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"shared/db"
	"shared/sealed"
)

// aws_connections.status
const (
	statusPending = "pending" // the user has not finished signing in
	statusOK      = "ok"
	statusReauth  = "reauth" // AWS or the user ended it; its profiles stay for the next sign-in
)

// connection is one sign-in to AWS.
type connection struct {
	ID, User, Kind, Label, Status string
	Identity, Account, Region     string
	DisconnectAt                  time.Time // zero: none
	Version                       int64     // bumped by every write of secret; the conditional-write key
	LeaseUntil                    time.Time // a replica is refreshing until then
	secret                        secret
}

// secret is what mints credentials. It is stored sealed, and never leaves this service.
type secret struct {
	// key
	KeyID     string `json:"key_id,omitempty"`
	KeySecret string `json:"key_secret,omitempty"`

	// sso: the registered client. login has a fixed client id.
	ClientID     string    `json:"client_id,omitempty"`
	ClientSecret string    `json:"client_secret,omitempty"`
	ClientExp    time.Time `json:"client_exp,omitzero"`

	// sso and login, once signed in
	AccessToken  string    `json:"access_token,omitempty"` // sso
	Creds        *awsCreds `json:"creds,omitempty"`        // login: its access token is a set of credentials
	RefreshToken string    `json:"refresh_token,omitempty"`
	Expires      time.Time `json:"expires,omitzero"` // of the two above
	DPoPKey      string    `json:"dpop_key,omitempty"`

	// while pending
	DeviceCode      string        `json:"device_code,omitempty"`
	Verifier        string        `json:"verifier,omitempty"`
	State           string        `json:"state,omitempty"`
	Replaces        string        `json:"replaces,omitempty"` // the connection this signs in to again
	DisconnectAfter time.Duration `json:"disconnect_after,omitempty"`
}

type profile struct {
	Name, Connection      string
	Account, Role, Region string
	Access                string
	Duration              time.Duration // 0: the longest AWS allows
}

// request is everything the broker knows about one workspace asking for one profile.
type request struct {
	user      person
	email     string
	workspace string
	profile   profile
	conn      connection
}

var errNotFound = errors.New("not found")

type store struct {
	db  *pgxpool.Pool
	box *sealed.Box
	now func() time.Time
}

// person is a user as SSO last described them.
func (s *store) person(ctx context.Context, user string) (person, string, error) {
	var seen db.Time
	var groups, email string
	err := s.db.QueryRow(ctx, `SELECT email, sso_seen, sso_groups FROM users WHERE id = $1`, user).Scan(&email, &seen, &groups)
	if errors.Is(err, pgx.ErrNoRows) {
		return person{}, "", errNotFound
	}
	return person{groups: strings.Split(groups, ","), ssoSeen: seen.Time}, email, err
}

// request finds the workspace an actor is and the profile it asks for, which must be on for that very workspace.
// errNotFound: it is not.
func (s *store) request(ctx context.Context, id identity, name string) (request, error) {
	var r request
	var seen db.Time
	var groups, conn string
	var seconds int64
	err := s.db.QueryRow(ctx, `
		SELECT u.email, u.sso_seen, u.sso_groups, w.name, p.name, p.connection_id, p.account, p.role, p.region, p.access, p.duration_s
		FROM workspaces w
		JOIN users u ON u.id = w.user_id
		JOIN aws_workspace_profiles wp ON wp.user_id = w.user_id AND wp.workspace = w.name
		JOIN aws_profiles p ON p.user_id = wp.user_id AND p.name = wp.profile
		WHERE w.atespace = $1 AND w.actor = $2 AND w.user_id = $3 AND p.name = $4`,
		id.Atespace, id.Actor, id.User, name).Scan(&r.email, &seen, &groups, &r.workspace, &r.profile.Name, &conn,
		&r.profile.Account, &r.profile.Role, &r.profile.Region, &r.profile.Access, &seconds)
	if errors.Is(err, pgx.ErrNoRows) {
		return request{}, errNotFound
	}
	if err != nil {
		return request{}, err
	}
	r.user = person{groups: strings.Split(groups, ","), ssoSeen: seen.Time}
	r.profile.Connection, r.profile.Duration = conn, time.Duration(seconds)*time.Second
	r.conn, err = s.connection(ctx, id.User, conn)
	return r, err
}

// connection reads one of user's sign-ins, with its secret if it still has one.
func (s *store) connection(ctx context.Context, user, id string) (connection, error) {
	c := connection{ID: id, User: user}
	var box []byte
	var end, lease db.Time
	err := s.db.QueryRow(ctx, `SELECT kind, label, status, identity, account, region, ciphertext, disconnect_at, version, lease_until
		FROM aws_connections WHERE id = $1 AND user_id = $2`, id, user).
		Scan(&c.Kind, &c.Label, &c.Status, &c.Identity, &c.Account, &c.Region, &box, &end, &c.Version, &lease)
	if errors.Is(err, pgx.ErrNoRows) {
		return connection{}, errNotFound
	}
	if err != nil {
		return connection{}, err
	}
	c.DisconnectAt, c.LeaseUntil = end.Time, lease.Time
	if box != nil {
		b, err := s.box.Open(sealed.AWSConnection, user, box)
		if err != nil {
			return connection{}, err
		}
		if err := json.Unmarshal(b, &c.secret); err != nil {
			return connection{}, errors.New("stored sign-in is not readable") // the JSON error could quote it
		}
	}
	return c, nil
}

func (s *store) seal(c connection) ([]byte, error) {
	b, err := json.Marshal(c.secret) //nolint:gosec // sealed below, never stored or sent as it is
	if err != nil {
		return nil, err
	}
	return s.box.Seal(sealed.AWSConnection, c.User, b), nil
}

// add stores a new connection, refusing more than maxConns. Unfinished ones don't count, as the page doesn't show them:
// starting another drops the oldest instead.
func (s *store) add(ctx context.Context, c connection) error {
	box, err := s.seal(c)
	if err != nil {
		return err
	}
	if _, err := s.db.Exec(ctx, `DELETE FROM aws_connections WHERE id IN (SELECT id FROM aws_connections
		WHERE user_id = $1 AND status = 'pending' ORDER BY created DESC OFFSET $2)`, c.User, maxPending-1); err != nil {
		return err
	}
	tag, err := s.db.Exec(ctx, `INSERT INTO aws_connections (id, user_id, kind, label, status, identity, account, region, ciphertext, disconnect_at)
		SELECT $1, $2, $3, $4, $5, $6, $7, $8, $9, $10
		WHERE (SELECT count(*) FROM aws_connections WHERE user_id = $2 AND status <> 'pending') < $11`,
		c.ID, c.User, c.Kind, c.Label, c.Status, c.Identity, c.Account, c.Region, box, db.OrNull(c.DisconnectAt), maxConns)
	if err == nil && tag.RowsAffected() == 0 {
		return deny("you have %d AWS sign-ins already; remove one first", maxConns)
	}
	return err
}

// finish turns the pending sign-in into a working one, or gives its secret to the connection it renews.
func (s *store) finish(ctx context.Context, c connection) (string, error) {
	target := c.ID
	if c.secret.Replaces != "" {
		target = c.secret.Replaces
	}
	if d := c.secret.DisconnectAfter; d > 0 {
		c.DisconnectAt = s.now().Add(d)
	}
	pending := c.ID
	c.secret.DeviceCode, c.secret.Verifier, c.secret.State, c.secret.Replaces, c.secret.DisconnectAfter = "", "", "", "", 0
	box, err := s.seal(c)
	if err != nil {
		return "", err
	}
	return target, pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		if target != pending {
			// Gone: another request finished it.
			if err := oneRow(tx.Exec(ctx, `DELETE FROM aws_connections WHERE id = $1 AND user_id = $2 AND status = 'pending'`, pending, c.User)); err != nil {
				return err
			}
		}
		want := statusPending
		if target != pending {
			want = "" // renewing works from any state
		}
		return oneRow(tx.Exec(ctx, `UPDATE aws_connections SET status = 'ok', identity = $3, account = $4, ciphertext = $5, disconnect_at = $6,
			version = version + 1, lease_until = NULL
			WHERE id = $1 AND user_id = $2 AND ($7 = '' OR status = $7)`,
			target, c.User, c.Identity, c.Account, box, db.OrNull(c.DisconnectAt), want))
	})
}

// lease claims the right to refresh this version. False if it moved on or another replica has it.
func (s *store) lease(ctx context.Context, c connection, until time.Time) (bool, error) {
	tag, err := s.db.Exec(ctx, `UPDATE aws_connections SET lease_until = $4
		WHERE id = $1 AND user_id = $2 AND version = $3 AND status = 'ok' AND (lease_until IS NULL OR lease_until <= $5)`,
		c.ID, c.User, c.Version, until, s.now())
	return err == nil && tag.RowsAffected() == 1, err
}

// saveRefreshed stores c's new secret as the next version. No-op if the version moved: a newer sign-in wins.
func (s *store) saveRefreshed(ctx context.Context, c connection) error {
	box, err := s.seal(c)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(ctx, `UPDATE aws_connections SET ciphertext = $4, version = version + 1, lease_until = NULL
		WHERE id = $1 AND user_id = $2 AND version = $3 AND status = 'ok'`, c.ID, c.User, c.Version, box)
	return err
}

// end forgets a connection's secret. Its profiles stay, for when the user signs in again. No-op if the version moved.
func (s *store) end(ctx context.Context, c connection) error {
	_, err := s.db.Exec(ctx, `UPDATE aws_connections SET status = 'reauth', ciphertext = NULL, lease_until = NULL
		WHERE id = $1 AND user_id = $2 AND version = $3`, c.ID, c.User, c.Version)
	return err
}

func (s *store) addProfile(ctx context.Context, user string, p profile) error {
	tag, err := s.db.Exec(ctx, `INSERT INTO aws_profiles (user_id, name, connection_id, account, role, region, access, duration_s)
		SELECT $1, $2, $3, $4, $5, $6, $7, $8 WHERE (SELECT count(*) FROM aws_profiles WHERE user_id = $1) < $9`,
		user, p.Name, p.Connection, p.Account, p.Role, p.Region, p.Access, int64(p.Duration/time.Second), maxProfiles)
	var pg *pgconn.PgError
	switch {
	case errors.As(err, &pg) && pg.Code == "23505":
		return deny("you already have a profile named %s", p.Name)
	case err == nil && tag.RowsAffected() == 0:
		return deny("you have %d profiles already; remove one first", maxProfiles)
	}
	return err
}

// audit records issued credentials in the request log admins see. What was issued, never the credentials.
func (s *store) audit(ctx context.Context, user, email, detail string, id identity) error {
	_, err := s.db.Exec(ctx, `INSERT INTO requests (user_id, email, action, result, detail, atespace, actor)
		VALUES ($1, $2, 'aws-credentials', 'ok', $3, $4, $5)`, user, email, detail, id.Atespace, id.Actor)
	return err
}

// tidy drops sign-ins nobody finished and forgets the secrets of those past the end the user set.
func (s *store) tidy(ctx context.Context) error {
	now := s.now()
	if _, err := s.db.Exec(ctx, `DELETE FROM aws_connections WHERE status = 'pending' AND created < $1`, now.Add(-pendingFor)); err != nil {
		return err
	}
	_, err := s.db.Exec(ctx, `UPDATE aws_connections SET status = 'reauth', ciphertext = NULL, version = version + 1, lease_until = NULL
		WHERE status = 'ok' AND disconnect_at <= $1`, now)
	return err
}

func oneRow(tag pgconn.CommandTag, err error) error {
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return fmt.Errorf("sign-in: %w", errNotFound)
	}
	return nil
}
