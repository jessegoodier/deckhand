// Package dbtest gives each test its own migrated Postgres database.
//
// TEST_DATABASE_URL is a superuser's URL of a throwaway server: `just test-db` starts one, and CI does the same. Without
// it, tests that need a database are skipped, except in CI, where they fail.
package dbtest

import (
	"context"
	"crypto/rand"
	"os"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"shared/db"
)

// New is a pool on a fresh database, dropped after the test.
func New(t *testing.T) *pgxpool.Pool {
	t.Helper()
	url := os.Getenv("TEST_DATABASE_URL")
	if url == "" {
		if os.Getenv("CI") != "" {
			t.Fatal("TEST_DATABASE_URL is not set")
		}
		t.Skip("TEST_DATABASE_URL is not set (just test-db)")
	}
	ctx := context.Background()
	admin, err := pgx.Connect(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	name := "t_" + strings.ToLower(rand.Text()[:16])
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+name); err != nil {
		t.Fatal(err)
	}
	cfg, err := pgxpool.ParseConfig(url)
	if err != nil {
		t.Fatal(err)
	}
	cfg.ConnConfig.Database = name
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		pool.Close()
		if _, err := admin.Exec(ctx, "DROP DATABASE "+name+" WITH (FORCE)"); err != nil {
			t.Error(err)
		}
		_ = admin.Close(ctx)
	})
	if err := db.Migrate(ctx, pool, db.Roles{}); err != nil {
		t.Fatal(err)
	}
	return pool
}

// As is a second pool on pool's database with only the rights that a service's login gets. roles says which login it is.
func As(t *testing.T, pool *pgxpool.Pool, roles func(login string) db.Roles) *pgxpool.Pool {
	t.Helper()
	login := "r_" + strings.ToLower(rand.Text()[:16])
	Exec(t, pool, "CREATE ROLE "+login)
	t.Cleanup(func() { // runs before New's
		Exec(t, pool, "DROP OWNED BY "+login)
		Exec(t, pool, "DROP ROLE "+login)
	})
	if err := db.Migrate(context.Background(), pool, roles(login)); err != nil {
		t.Fatal(err)
	}
	cfg := pool.Config()
	cfg.AfterConnect = func(ctx context.Context, c *pgx.Conn) error {
		_, err := c.Exec(ctx, "SET ROLE "+login)
		return err
	}
	limited, err := pgxpool.NewWithConfig(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(limited.Close)
	return limited
}

// Exec runs setup SQL.
func Exec(t *testing.T, pool *pgxpool.Pool, sql string, args ...any) {
	t.Helper()
	if _, err := pool.Exec(context.Background(), sql, args...); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
}

// Get reads one value.
func Get[T any](t *testing.T, pool *pgxpool.Pool, sql string, args ...any) T {
	t.Helper()
	var v T
	if err := pool.QueryRow(context.Background(), sql, args...).Scan(&v); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
	return v
}
