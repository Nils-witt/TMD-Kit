package apitoken_test

import (
	"errors"
	"testing"
	"time"

	"nilswitt.dev/tmd-kit/internal/testutil"
	"nilswitt.dev/tmd-kit/tokens"
	"nilswitt.dev/tmd-kit/tokens/apitoken"
)

const (
	alice = "alice-sub"
	bob   = "bob-sub"
)

func newService(t *testing.T) *apitoken.Service {
	t.Helper()

	pool := testutil.PostgresPool(t)
	if err := tokens.Migrate(t.Context(), pool); err != nil {
		t.Fatal(err)
	}

	return apitoken.New(pool, "address", nil)
}

// TestService runs one owner's tokens through their life: issued, listed,
// used, revoked; and keeps them apart from another owner's.
func TestService(t *testing.T) {
	t.Parallel()

	s := newService(t)
	ctx := t.Context()
	future := time.Now().Add(time.Hour)

	tok, secret, err := s.Issue(ctx, apitoken.Spec{Owner: alice, Name: " ci ", CreatedBy: alice, ExpiresAt: &future})
	if err != nil {
		t.Fatal(err)
	}

	if tok.Name != "ci" || tok.OwnerKind != tokens.OwnerUser || tok.Hint != tokens.Hint(secret) || !tokens.HasKind(secret, "address", tokens.KindAPI) {
		t.Errorf("issued %+v, secret %q", tok, secret)
	}

	if _, _, err := s.Issue(ctx, apitoken.Spec{Owner: bob, Name: "bob's", CreatedBy: bob}); err != nil {
		t.Fatal(err)
	}

	list, err := s.List(ctx, alice)
	if err != nil || len(list) != 1 || list[0].ID != tok.ID || list[0].ExpiresAt == nil {
		t.Fatalf("List = %+v, %v", list, err)
	}

	got, err := s.Authenticate(ctx, secret)
	if err != nil || got.Owner != alice || got.ID != tok.ID {
		t.Fatalf("Authenticate = %+v, %v", got, err)
	}

	if list, _ := s.List(ctx, alice); list[0].LastUsedAt == nil {
		t.Error("the use was not recorded")
	}

	if err := s.Revoke(ctx, bob, tok.ID); !errors.Is(err, tokens.ErrNotFound) {
		t.Errorf("bob revoked alice's token: %v", err)
	}

	if err := s.Revoke(ctx, alice, tok.ID); err != nil {
		t.Fatal(err)
	}

	if err := s.Revoke(ctx, alice, tok.ID); !errors.Is(err, tokens.ErrNotFound) {
		t.Errorf("revoked twice: %v", err)
	}

	if _, err := s.Authenticate(ctx, secret); !errors.Is(err, tokens.ErrUnauthenticated) {
		t.Errorf("a revoked token authenticated: %v", err)
	}

	if list, _ := s.List(ctx, alice); len(list) != 0 {
		t.Errorf("a revoked token is listed: %+v", list)
	}
}

func TestService_AuthenticateRejects(t *testing.T) {
	t.Parallel()

	s := newService(t)
	ctx := t.Context()

	other, err := tokens.Generate("tiles", tokens.KindAPI)
	if err != nil {
		t.Fatal(err)
	}

	unknown, err := tokens.Generate("address", tokens.KindAPI)
	if err != nil {
		t.Fatal(err)
	}

	mcp, err := tokens.Generate("address", tokens.KindMCP)
	if err != nil {
		t.Fatal(err)
	}

	for name, raw := range map[string]string{
		"another service's": other, "unknown": unknown, "an MCP token": mcp, "legacy": "asv_abcdef", "empty": "",
	} {
		if _, err := s.Authenticate(ctx, raw); !errors.Is(err, tokens.ErrUnauthenticated) {
			t.Errorf("%s: err = %v, want ErrUnauthenticated", name, err)
		}
	}
}

func TestService_Replace(t *testing.T) {
	t.Parallel()

	s := newService(t)
	ctx := t.Context()

	owner, err := tokens.ServiceOwner("tiles")
	if err != nil {
		t.Fatal(err)
	}

	first, exp, err := s.Replace(ctx, owner, "auto:t1", time.Hour)
	if err != nil || exp.IsZero() {
		t.Fatalf("Replace = %v, %v", exp, err)
	}

	other, _, err := s.Replace(ctx, owner, "auto:t2", 0)
	if err != nil {
		t.Fatal(err)
	}

	second, _, err := s.Replace(ctx, owner, "auto:t1", time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := s.Authenticate(ctx, first); !errors.Is(err, tokens.ErrUnauthenticated) {
		t.Errorf("the replaced token still works: %v", err)
	}

	for _, raw := range []string{second, other} {
		got, err := s.Authenticate(ctx, raw)
		if err != nil || got.OwnerKind != tokens.OwnerService || got.CreatedBy != apitoken.CreatedByDiscovery {
			t.Errorf("Authenticate = %+v, %v", got, err)
		}
	}

	if list, _ := s.List(ctx, owner); len(list) != 2 {
		t.Errorf("listed %d tokens, want one per instance", len(list))
	}
}

func TestService_Expired(t *testing.T) {
	t.Parallel()

	s := newService(t)
	ctx := t.Context()

	secret, _, err := s.Replace(ctx, "service:units", "auto:u1", time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}

	time.Sleep(5 * time.Millisecond)

	if _, err := s.Authenticate(ctx, secret); !errors.Is(err, tokens.ErrUnauthenticated) {
		t.Errorf("an expired token authenticated: %v", err)
	}
}

func TestService_IssueRejects(t *testing.T) {
	t.Parallel()

	s := newService(t)
	past := time.Now().Add(-time.Hour)

	for name, spec := range map[string]apitoken.Spec{
		"no name":    {Owner: alice, CreatedBy: alice},
		"no owner":   {Name: "ci", CreatedBy: alice},
		"no creator": {Owner: alice, Name: "ci"},
		"expired":    {Owner: alice, Name: "ci", CreatedBy: alice, ExpiresAt: &past},
	} {
		if _, _, err := s.Issue(t.Context(), spec); !errors.Is(err, tokens.ErrInvalid) {
			t.Errorf("%s: err = %v, want ErrInvalid", name, err)
		}
	}
}
