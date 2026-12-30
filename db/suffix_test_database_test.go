package db

import (
	"net/url"
	"os"
	"testing"
)

func clearPostgresEnv(t *testing.T) {
	t.Helper()

	original := suffixedTestDSN
	t.Cleanup(func() {
		suffixedTestDSN = original
	})

	for _, key := range []string{
		"ARTEX_PG_DSN",
		"ARTEX_PG_HOST",
		"ARTEX_PG_USER",
		"ARTEX_PG_PASSWORD",
		"ARTEX_PG_DBNAME",
		"ARTEX_PG_PORT",
		"ARTEX_PG_SSLMODE",
	} {
		t.Setenv(key, "")
	}
}

func TestSuffixTestDatabaseFromExplicitDSN(t *testing.T) {
	clearPostgresEnv(t)

	t.Setenv(
		"ARTEX_PG_DSN",
		"postgres://testuser:testpass@localhost:5432/artex?sslmode=disable",
	)

	SuffixTestDatabase("agent")

	got := os.Getenv("ARTEX_PG_DSN")
	u, err := url.Parse(got)
	if err != nil {
		t.Fatalf("parse suffixed DSN: %v", err)
	}

	if u.Path != "/artex_agent" {
		t.Fatalf("database path = %q, want %q", u.Path, "/artex_agent")
	}

	if u.Query().Get("sslmode") != "disable" {
		t.Fatalf("sslmode was not preserved: %q", u.RawQuery)
	}

	if u.User.Username() != "testuser" {
		t.Fatalf("username = %q, want testuser", u.User.Username())
	}

	password, ok := u.User.Password()
	if !ok || password != "testpass" {
		t.Fatal("password was not preserved")
	}
}

func TestSuffixTestDatabaseFromComponentEnvironment(t *testing.T) {
	clearPostgresEnv(t)

	t.Setenv("ARTEX_PG_HOST", "postgres")
	t.Setenv("ARTEX_PG_PORT", "5432")
	t.Setenv("ARTEX_PG_USER", "testuser")
	t.Setenv("ARTEX_PG_PASSWORD", "test pass")
	t.Setenv("ARTEX_PG_DBNAME", "artex")
	t.Setenv("ARTEX_PG_SSLMODE", "disable")

	SuffixTestDatabase("agent")

	got := os.Getenv("ARTEX_PG_DSN")
	if got == "" {
		t.Fatal("ARTEX_PG_DSN was not populated from component environment")
	}

	u, err := url.Parse(got)
	if err != nil {
		t.Fatalf("parse suffixed DSN: %v", err)
	}

	if u.Path != "/artex_agent" {
		t.Fatalf("database path = %q, want %q", u.Path, "/artex_agent")
	}

	if u.Host != "postgres:5432" {
		t.Fatalf("host = %q, want postgres:5432", u.Host)
	}

	password, ok := u.User.Password()
	if !ok || password != "test pass" {
		t.Fatal("password containing a space was not preserved")
	}

	if u.Query().Get("sslmode") != "disable" {
		t.Fatalf("sslmode = %q, want disable", u.Query().Get("sslmode"))
	}
}

func TestSuffixTestDatabaseWithoutConfigurationDoesNothing(t *testing.T) {
	clearPostgresEnv(t)

	SuffixTestDatabase("agent")

	if got := os.Getenv("ARTEX_PG_DSN"); got != "" {
		t.Fatalf("ARTEX_PG_DSN = %q, want empty", got)
	}
}
