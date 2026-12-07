package tokens_test

import (
	"context"
	"testing"

	"nilswitt.dev/tmd-kit/internal/testutil"
	"nilswitt.dev/tmd-kit/tokens"
	"nilswitt.dev/tmd-kit/tokens/apitoken"
	"nilswitt.dev/tmd-kit/tokens/mcptoken"
)

type allScopes struct{}

func (allScopes) Held(_ context.Context, _ string, scopes []string) ([]string, error) {
	return scopes, nil
}

// TestMigrate applies the migrations twice, as every startup does, beside a
// service's own goose table, and refuses to run over a leftover old table.
func TestMigrate(t *testing.T) {
	t.Parallel()

	pool := testutil.PostgresPool(t)
	ctx := t.Context()

	// A service's own goose migrations, with a version 1 of their own.
	if _, err := pool.Exec(ctx, `CREATE TABLE goose_db_version (id serial PRIMARY KEY, version_id bigint NOT NULL,
		is_applied boolean NOT NULL, tstamp timestamp DEFAULT now());
		INSERT INTO goose_db_version (version_id, is_applied) VALUES (0, true), (1, true)`); err != nil {
		t.Fatal(err)
	}

	for range 2 {
		if err := tokens.Migrate(ctx, pool); err != nil {
			t.Fatal(err)
		}
	}

	var n int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM `+tokens.VersionTable+` WHERE version_id = 1`).Scan(&n); err != nil || n != 1 {
		t.Errorf("kit migration 1 recorded %d times (%v)", n, err)
	}

	leftover := testutil.PostgresPool(t)
	if _, err := leftover.Exec(ctx, `CREATE TABLE api_tokens (token_hash text)`); err != nil {
		t.Fatal(err)
	}

	if err := tokens.Migrate(ctx, leftover); err == nil {
		t.Error("migrated over a leftover api_tokens table")
	}
}

func TestStore_RevokeOwner(t *testing.T) {
	t.Parallel()

	pool := testutil.PostgresPool(t)
	ctx := t.Context()

	if err := tokens.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}

	api := apitoken.New(pool, "tiles", nil)

	mcp, err := mcptoken.New(pool, mcptoken.Options{Service: "tiles", Scopes: []mcptoken.Scope{{Name: "maps:read"}}, Authorizer: allScopes{}})
	if err != nil {
		t.Fatal(err)
	}

	issue := func(owner string) (string, string) {
		_, a, err := api.Issue(ctx, apitoken.Spec{Owner: owner, Name: "ci", CreatedBy: owner})
		if err != nil {
			t.Fatal(err)
		}

		_, m, err := mcp.Issue(ctx, mcptoken.Spec{Owner: owner, Name: "claude", CreatedBy: owner, Scopes: []string{"maps:read"}})
		if err != nil {
			t.Fatal(err)
		}

		return a, m
	}

	aliceAPI, aliceMCP := issue("alice-sub")
	bobAPI, _ := issue("bob-sub")

	store := tokens.NewStore(pool)

	if n, err := store.RevokeOwner(ctx, "alice-sub"); err != nil || n != 2 {
		t.Fatalf("RevokeOwner = %d, %v; want 2", n, err)
	}

	if n, err := store.RevokeOwner(ctx, "alice-sub"); err != nil || n != 0 {
		t.Errorf("revoking again = %d, %v; want 0", n, err)
	}

	if _, err := api.Authenticate(ctx, aliceAPI); err == nil {
		t.Error("alice's API token still works")
	}

	if _, err := mcp.Authenticate(ctx, aliceMCP); err == nil {
		t.Error("alice's MCP token still works")
	}

	if _, err := api.Authenticate(ctx, bobAPI); err != nil {
		t.Errorf("bob's token stopped working: %v", err)
	}
}
