// aws-credential-broker: gives a user's Substrate actors temporary AWS credentials for the profiles the user turned on
// for them. It keeps the user's sign-ins to AWS (IAM Identity Center, `aws login`, an IAM key), sealed, and has no AWS
// identity of its own.
//
//	:8080  workspaces, through atenet-egress, which adds the actor JWT
//	:8443  workspace-gateway, over mTLS: signing in and adding profiles
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"shared/db"
	"shared/sealed"
	"shared/team"
)

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

// list is a comma-separated variable's values.
func list(k string) []string {
	return strings.FieldsFunc(os.Getenv(k), func(r rune) bool { return r == ',' || r == ' ' })
}

func fatal(what string, err error) {
	slog.Error(what, "err", err)
	os.Exit(1)
}

// serverTLS presents the pod's servicedns certificate and requires a podidentity client certificate carrying the
// gateway's SPIFFE ID. Files are re-read per handshake: kubelet rotates them in place.
func serverTLS(certFile, clientCAFile, callerID string) (*tls.Config, error) {
	loadPool := func() (*x509.CertPool, error) {
		pem, err := os.ReadFile(clientCAFile) //nolint:gosec // clientCAFile is mounted podidentity trust bundle path
		if err != nil {
			return nil, err
		}
		p := x509.NewCertPool()
		if !p.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("no certificates in %s", clientCAFile)
		}
		return p, nil
	}
	loadCert := func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		b, err := os.ReadFile(certFile) //nolint:gosec // certFile is mounted servicedns cert bundle path
		if err != nil {
			return nil, err
		}
		c, err := tls.X509KeyPair(b, b) // credential bundle: key + chain in one PEM
		return &c, err
	}
	if _, err := loadPool(); err != nil { // fail fast on a missing projection
		return nil, err
	}
	if _, err := loadCert(nil); err != nil {
		return nil, err
	}
	return &tls.Config{MinVersion: tls.VersionTLS13, GetCertificate: loadCert, GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
		pool, err := loadPool()
		if err != nil {
			return nil, err
		}
		return &tls.Config{MinVersion: tls.VersionTLS13, GetCertificate: loadCert, ClientAuth: tls.RequireAndVerifyClientCert,
			ClientCAs: pool, VerifyConnection: requireURISAN(callerID), NextProtos: []string{"http/1.1"}}, nil
	}}, nil
}

func requireURISAN(want string) func(tls.ConnectionState) error {
	return func(cs tls.ConnectionState) error {
		if len(cs.PeerCertificates) == 0 {
			return errors.New("client certificate required")
		}
		for _, u := range cs.PeerCertificates[0].URIs {
			if u.String() == want {
				return nil
			}
		}
		return fmt.Errorf("client certificate is not %s", want)
	}
}

func main() {
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, nil)))
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()

	id, err := team.Parse(os.Getenv("TEAM"))
	if err != nil {
		fatal("bad TEAM", err)
	}
	fresh, err := time.ParseDuration(env("SSO_STALE_AFTER", "24h"))
	if err != nil {
		fatal("bad SSO_STALE_AFTER", err)
	}
	rules := policy{groups: list("GROUPS"), accounts: list("ALLOWED_ACCOUNTS"), readOnlyRoles: list("READ_ONLY_ROLES"), ssoFresh: fresh}
	if err := rules.check(); err != nil {
		fatal("policy", err)
	}
	auth, err := newOIDCVerifier(id, env("ACTOR_JWT_ISSUER", "https://idp.ate-system.svc"),
		env("ACTOR_JWT_AUDIENCE", "aws-credentials"), os.Getenv("ACTOR_JWT_CA_FILE"))
	if err != nil {
		fatal("jwt verifier", err)
	}
	box, err := sealed.Load(env("ENCRYPTION_KEYS", "/var/run/encryption/keys"))
	if err != nil {
		fatal("encryption keys", err)
	}
	if os.Getenv("GATEWAY_SPIFFE_ID") == "" {
		fatal("tls", errors.New("GATEWAY_SPIFFE_ID is required"))
	}
	tlsCfg, err := serverTLS(env("SERVER_CERT", "/run/servicedns/credential-bundle.pem"),
		env("CLIENT_CA", "/run/podidentity/trust-bundle.pem"), os.Getenv("GATEWAY_SPIFFE_ID"))
	if err != nil {
		fatal("tls", err)
	}
	pool, err := db.Open(ctx)
	if err != nil {
		fatal("database", err)
	}
	defer pool.Close()

	b := &broker{auth: auth, rules: rules, now: time.Now, store: &store{db: pool, box: box, now: time.Now},
		aws: &awsAPI{endpoint: os.Getenv("TEST_ENDPOINT"), client: &http.Client{Timeout: 20 * time.Second,
			Transport: &http.Transport{Proxy: nil, ForceAttemptHTTP2: true, IdleConnTimeout: time.Minute}}}}
	if b.aws.endpoint != "" {
		slog.Warn("not using AWS: every call goes to a test endpoint", "endpoint", b.aws.endpoint)
	}

	workspaces := &http.Server{Addr: env("LISTEN_ADDR", ":8080"), Handler: b.routes(), ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute}
	gateway := &http.Server{Addr: env("MANAGE_ADDR", ":8443"), Handler: b.manageRoutes(), TLSConfig: tlsCfg, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute}
	failed := make(chan error, 2)
	go func() { failed <- workspaces.ListenAndServe() }()
	go func() { failed <- gateway.ListenAndServeTLS("", "") }()
	go func() {
		for {
			if err := b.store.tidy(ctx); err != nil && ctx.Err() == nil {
				slog.Error("tidy", "err", err)
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(10 * time.Minute):
			}
		}
	}()
	slog.Info("listening", "workspaces", workspaces.Addr, "gateway", gateway.Addr, "groups", rules.groups, "accounts", rules.accounts)

	select {
	case err = <-failed:
	case <-ctx.Done():
	}
	c, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_ = workspaces.Shutdown(c)
	_ = gateway.Shutdown(c)
	b.wg.Wait() // bounded by leaseFor; terminationGracePeriodSeconds covers it
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		pool.Close()
		fatal("serve", err) //nolint:gocritic // the deferred calls are done by hand
	}
}
