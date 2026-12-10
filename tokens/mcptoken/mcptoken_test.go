package mcptoken_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"nilswitt.dev/tmd-kit/internal/testutil"
	"nilswitt.dev/tmd-kit/tokens"
	"nilswitt.dev/tmd-kit/tokens/mcptoken"
)

const (
	alice     = "alice-sub"
	mapsRead  = "maps:read"
	mapsWrite = "maps:write"
	mapM1     = "map:m1"
)

// fakeAuthorizer grants owners what rights holds now, refuses disabled
// owners, and refuses "map:forbidden" at issue time.
type fakeAuthorizer struct {
	mu       sync.Mutex
	rights   map[string][]string
	disabled map[string]bool
}

func (f *fakeAuthorizer) Held(_ context.Context, owner string, scopes []string) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	if f.disabled[owner] {
		return nil, tokens.ErrUnauthenticated
	}

	// Returns one it was not asked about, which the service must drop.
	held := []string{"maps:delete"}

	for _, sc := range scopes {
		if slices.Contains(f.rights[owner], sc) {
			held = append(held, sc)
		}
	}

	return held, nil
}

func (f *fakeAuthorizer) CheckGrant(_ context.Context, _, scope string) error {
	if scope == "map:forbidden" {
		return tokens.ErrInvalid
	}

	return nil
}

// CheckGrants refuses more than one map grant on a token.
func (f *fakeAuthorizer) CheckGrants(_ context.Context, _ string, scopes []string) error {
	maps := 0

	for _, sc := range scopes {
		if strings.HasPrefix(sc, "map:") {
			maps++
		}
	}

	if maps > 1 {
		return tokens.ErrInvalid
	}

	return nil
}

func (f *fakeAuthorizer) set(owner string, rights ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.rights[owner] = rights
}

func newService(t *testing.T) (*mcptoken.Service, *fakeAuthorizer) {
	t.Helper()

	pool := testutil.PostgresPool(t)
	if err := tokens.Migrate(t.Context(), pool); err != nil {
		t.Fatal(err)
	}

	auth := &fakeAuthorizer{rights: map[string][]string{}, disabled: map[string]bool{}}

	s, err := mcptoken.New(pool, mcptoken.Options{
		Service: "tiles", Authorizer: auth,
		Scopes: []mcptoken.Scope{{Name: mapsRead}, {Name: mapsWrite}, {Name: "maps:delete"}, {Name: "map:{id}"}},
	})
	if err != nil {
		t.Fatal(err)
	}

	return s, auth
}

// TestService issues a token and checks that it holds only what its owner
// holds at the time of each request.
func TestService(t *testing.T) {
	t.Parallel()

	s, auth := newService(t)
	ctx := t.Context()

	tok, secret, err := s.Issue(ctx, mcptoken.Spec{
		Owner: alice, Name: "claude", CreatedBy: alice, Scopes: []string{mapsWrite, mapM1, mapsRead, mapsRead},
	})
	if err != nil {
		t.Fatal(err)
	}

	if want := []string{mapM1, mapsRead, mapsWrite}; !slices.Equal(tok.Scopes, want) || !tokens.HasKind(secret, "tiles", tokens.KindMCP) {
		t.Errorf("issued %v (%q), want scopes %v", tok.Scopes, secret, want)
	}

	list, err := s.List(ctx, alice)
	if err != nil || len(list) != 1 || !slices.Equal(list[0].Scopes, tok.Scopes) {
		t.Fatalf("List = %+v, %v", list, err)
	}

	auth.set(alice, mapsRead, mapsWrite, mapM1)

	got, err := s.Authenticate(ctx, secret)
	if err != nil || !slices.Equal(got.Scopes, tok.Scopes) || got.Owner != alice {
		t.Errorf("Authenticate = %+v, %v", got, err)
	}

	// The owner lost a right: so did the token.
	auth.set(alice, mapsRead)

	if got, err := s.Authenticate(ctx, secret); err != nil || !slices.Equal(got.Scopes, []string{mapsRead}) {
		t.Errorf("after losing maps:write: %v, %v", got.Scopes, err)
	}

	auth.disabled[alice] = true

	if _, err := s.Authenticate(ctx, secret); !errors.Is(err, tokens.ErrUnauthenticated) {
		t.Errorf("a disabled owner's token: %v", err)
	}

	if err := s.Revoke(ctx, alice, tok.ID); err != nil {
		t.Fatal(err)
	}

	if list, _ := s.List(ctx, alice); len(list) != 0 {
		t.Errorf("a revoked token is listed: %+v", list)
	}
}

func TestService_IssueRejects(t *testing.T) {
	t.Parallel()

	s, _ := newService(t)

	for name, scopes := range map[string][]string{
		"no scope":        nil,
		"unknown scope":   {mapsRead, "layers:read"},
		"refused grant":   {"map:forbidden"},
		"empty map grant": {"map:"},
		"two map grants":  {"map:a", "map:b"},
	} {
		_, _, err := s.Issue(t.Context(), mcptoken.Spec{Owner: alice, Name: "x", CreatedBy: alice, Scopes: scopes})
		if !errors.Is(err, tokens.ErrInvalid) {
			t.Errorf("%s: err = %v, want ErrInvalid", name, err)
		}
	}
}

// TestService_AddScope grants tokens one more scope, checked as Issue checks
// a new token's: the fake allows at most one map grant per token.
func TestService_AddScope(t *testing.T) {
	t.Parallel()

	s, _ := newService(t)
	ctx := t.Context()

	issue := func(expires *time.Time) string {
		t.Helper()

		tok, _, err := s.Issue(ctx, mcptoken.Spec{Owner: alice, Name: "agent", CreatedBy: alice, ExpiresAt: expires, Scopes: []string{mapsRead}})
		if err != nil {
			t.Fatal(err)
		}

		return tok.ID
	}

	inAnHour := time.Now().Add(time.Hour)
	listed, revoked, expiring := issue(nil), issue(nil), issue(&inAnHour)

	if err := s.Revoke(ctx, alice, revoked); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name    string
		id      string
		scope   string
		wantErr error
	}{
		{name: "adds a scope", id: listed, scope: mapM1},
		{name: "adding it again is fine", id: listed, scope: mapM1},
		{name: "one the set check refuses", id: listed, scope: "map:m2", wantErr: tokens.ErrInvalid},
		{name: "a grant the authorizer refuses", id: listed, scope: "map:forbidden", wantErr: tokens.ErrInvalid},
		{name: "an unknown scope", id: listed, scope: "layers:read", wantErr: tokens.ErrInvalid},
		{name: "a revoked token", id: revoked, scope: mapsWrite, wantErr: tokens.ErrNotFound},
		{name: "an unknown token", id: "019a0000-0000-7000-8000-000000000000", scope: mapsWrite, wantErr: tokens.ErrNotFound},
		{name: "no token ID", id: "not-a-uuid", scope: mapsWrite, wantErr: tokens.ErrNotFound},
	}

	// Sequential: the later cases rely on the first.
	for _, tt := range tests {
		if err := s.AddScope(ctx, tt.id, tt.scope); !errors.Is(err, tt.wantErr) {
			t.Errorf("%s: err = %v, want %v", tt.name, err, tt.wantErr)
		}
	}

	list, err := s.List(ctx, alice)
	if err != nil {
		t.Fatal(err)
	}

	for _, tok := range list {
		want := []string{mapsRead}
		if tok.ID == listed {
			want = []string{mapM1, mapsRead}
		}

		if !slices.Equal(tok.Scopes, want) {
			t.Errorf("token %s has scopes %v, want %v", tok.ID, tok.Scopes, want)
		}
	}

	s.SetNow(func() time.Time { return inAnHour.Add(time.Minute) })

	if err := s.AddScope(ctx, expiring, mapsWrite); !errors.Is(err, tokens.ErrNotFound) {
		t.Errorf("an expired token: err = %v, want ErrNotFound", err)
	}
}

func TestService_AuthenticateRejectsAPITokens(t *testing.T) {
	t.Parallel()

	s, _ := newService(t)

	api, err := tokens.Generate("tiles", tokens.KindAPI)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := s.Authenticate(t.Context(), api); !errors.Is(err, tokens.ErrUnauthenticated) {
		t.Errorf("err = %v, want ErrUnauthenticated", err)
	}
}

func TestNew_Requires(t *testing.T) {
	t.Parallel()

	if _, err := mcptoken.New(nil, mcptoken.Options{Service: "tiles"}); err == nil {
		t.Error("created without scopes and authorizer")
	}
}
