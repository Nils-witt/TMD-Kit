package tokenhttp_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"

	"nilswitt.dev/tmd-kit/auth"
	"nilswitt.dev/tmd-kit/internal/testutil"
	"nilswitt.dev/tmd-kit/oidcauth"
	"nilswitt.dev/tmd-kit/oidcauth/oidctest"
	"nilswitt.dev/tmd-kit/tokens"
	"nilswitt.dev/tmd-kit/tokens/apitoken"
	"nilswitt.dev/tmd-kit/tokens/mcptoken"
	"nilswitt.dev/tmd-kit/tokens/tokenhttp"
)

const (
	nameKey   = "name"
	scopesKey = "scopes"
	tokensKey = "tokens"
	addrRead  = "addresses:read"
	service   = "address"
	clientID  = "tmd"
	admins    = "admins"
)

type holdsAll struct{}

func (holdsAll) Held(_ context.Context, _ string, scopes []string) ([]string, error) {
	return scopes, nil
}

// stack is a service as it wires the kit: the middleware in front of the
// token routes and an API route.
type stack struct {
	engine *gin.Engine
	idp    *oidctest.Provider
}

func newStack(t *testing.T) *stack {
	t.Helper()

	pool := testutil.PostgresPool(t)
	if err := tokens.Migrate(t.Context(), pool); err != nil {
		t.Fatal(err)
	}

	idp := oidctest.New(t, clientID)

	verifier, err := oidcauth.New(t.Context(), oidcauth.Options{Issuer: idp.Issuer(), Audience: clientID})
	if err != nil {
		t.Fatal(err)
	}

	api := apitoken.New(pool, service, nil)

	mcp, err := mcptoken.New(pool, mcptoken.Options{
		Service: service, Scopes: []mcptoken.Scope{{Name: addrRead, Description: "Look addresses up"}}, Authorizer: holdsAll{},
	})
	if err != nil {
		t.Fatal(err)
	}

	gin.SetMode(gin.TestMode)

	r := gin.New()
	authed := r.Group("", auth.Middleware(auth.Options{Service: service, OIDC: verifier, APITokens: api, MCPTokens: mcp}))
	tokenhttp.Register(authed, tokenhttp.Options{APITokens: api, MCPTokens: mcp, AdminGroup: admins})
	authed.GET("/api/whoami", func(c *gin.Context) {
		p, _ := auth.From(c)
		c.JSON(http.StatusOK, gin.H{"subject": p.Subject, "method": p.Method})
	})

	return &stack{engine: r, idp: idp}
}

// user returns the access token of sub, in groups.
func (s *stack) user(t *testing.T, sub string, groups ...string) string {
	t.Helper()

	c := s.idp.Claims()
	c["sub"], c["groups"] = sub, groups

	return s.idp.Token(t, c)
}

func (s *stack) do(t *testing.T, method, path, bearer string, body any) (int, map[string]any) {
	t.Helper()

	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatal(err)
		}
	}

	req := httptest.NewRequestWithContext(t.Context(), method, path, &buf)
	req.Header.Set("Authorization", "Bearer "+bearer)

	w := httptest.NewRecorder()
	s.engine.ServeHTTP(w, req)

	var out map[string]any
	if w.Body.Len() > 0 {
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatalf("%s %s: %v: %s", method, path, err, w.Body)
		}
	}

	return w.Code, out
}

// TestOwnTokens walks a user through their tokens: issue, list, use,
// refused uses, revoke; and keeps other users out.
func TestOwnTokens(t *testing.T) {
	t.Parallel()

	s := newStack(t)
	alice, bob := s.user(t, "alice-sub"), s.user(t, "bob-sub")

	code, created := s.do(t, http.MethodPost, tokenhttp.APITokensPath, alice, map[string]any{nameKey: "ci"})
	if code != http.StatusCreated || created["owner"] != "alice-sub" || created["owner_kind"] != "user" || created["created_by"] != "alice-sub" {
		t.Fatalf("POST = %d %v", code, created)
	}

	secret, id := field[string](t, created, "token"), field[string](t, created, "id")

	if code, who := s.do(t, http.MethodGet, "/api/whoami", secret, nil); code != http.StatusOK || who["subject"] != "alice-sub" || who["method"] != "api_token" {
		t.Errorf("using the token: %d %v", code, who)
	}

	// The token can't mint more, nor list them.
	if code, _ := s.do(t, http.MethodPost, tokenhttp.APITokensPath, secret, map[string]any{nameKey: "more"}); code != http.StatusForbidden {
		t.Errorf("a token issued a token: %d", code)
	}

	code, list := s.do(t, http.MethodGet, tokenhttp.APITokensPath, alice, nil)
	if items, _ := list[tokensKey].([]any); code != http.StatusOK || len(items) != 1 {
		t.Fatalf("GET = %d %v", code, list)
	}

	if item := testutil.As[map[string]any](t, field[[]any](t, list, tokensKey)[0]); item["token"] != nil || item["hint"] != tokens.Hint(secret) || item["last_used_at"] == nil {
		t.Errorf("listed %v", item)
	}

	if code, list := s.do(t, http.MethodGet, tokenhttp.APITokensPath, bob, nil); code != http.StatusOK || len(field[[]any](t, list, tokensKey)) != 0 {
		t.Errorf("bob sees %v", list)
	}

	if code, _ := s.do(t, http.MethodDelete, tokenhttp.APITokensPath+"/"+id, bob, nil); code != http.StatusNotFound {
		t.Errorf("bob revoking alice's token: %d", code)
	}

	if code, _ := s.do(t, http.MethodDelete, tokenhttp.APITokensPath+"/"+id, alice, nil); code != http.StatusNoContent {
		t.Errorf("DELETE = %d", code)
	}

	if code, _ := s.do(t, http.MethodGet, "/api/whoami", secret, nil); code != http.StatusUnauthorized {
		t.Errorf("a revoked token: %d", code)
	}
}

func TestMCPTokens(t *testing.T) {
	t.Parallel()

	s := newStack(t)
	alice := s.user(t, "alice-sub")

	code, scopes := s.do(t, http.MethodGet, tokenhttp.MCPTokensPath+"/scopes", alice, nil)
	if list, _ := scopes[scopesKey].([]any); code != http.StatusOK || len(list) != 1 || testutil.As[map[string]any](t, list[0])[nameKey] != addrRead {
		t.Errorf("scopes = %d %v", code, scopes)
	}

	code, created := s.do(t, http.MethodPost, tokenhttp.MCPTokensPath, alice, map[string]any{nameKey: "claude", scopesKey: []string{addrRead}})
	if code != http.StatusCreated || field[[]any](t, created, scopesKey)[0] != addrRead {
		t.Fatalf("POST = %d %v", code, created)
	}

	// An MCP token is for /mcp only.
	if code, _ := s.do(t, http.MethodGet, "/api/whoami", field[string](t, created, "token"), nil); code != http.StatusUnauthorized {
		t.Errorf("an MCP token on the API: %d", code)
	}

	if code, _ := s.do(t, http.MethodPost, tokenhttp.MCPTokensPath, alice, map[string]any{nameKey: "x", scopesKey: []string{"tokens:write"}}); code != http.StatusBadRequest {
		t.Errorf("an unknown scope: %d", code)
	}

	if code, _ := s.do(t, http.MethodPost, tokenhttp.APITokensPath, alice, map[string]any{nameKey: "x", scopesKey: []string{addrRead}}); code != http.StatusBadRequest {
		t.Errorf("an API token with scopes: %d", code)
	}

	if code, _ := s.do(t, http.MethodPost, tokenhttp.APITokensPath, alice, map[string]any{nameKey: "x", "owner": "bob-sub"}); code != http.StatusBadRequest {
		t.Errorf("choosing the owner: %d", code)
	}
}

func TestServiceAccounts(t *testing.T) {
	t.Parallel()

	s := newStack(t)
	admin, user := s.user(t, "admin-sub", "users", admins), s.user(t, "alice-sub", "users")
	path := tokenhttp.ServiceAccountsPath + "/units/tokens"

	if code, _ := s.do(t, http.MethodPost, path, user, map[string]any{nameKey: "sync"}); code != http.StatusForbidden {
		t.Errorf("a user issued a service token: %d", code)
	}

	if code, _ := s.do(t, http.MethodGet, tokenhttp.ServiceAccountsPath+"/Bad_Name/tokens", admin, nil); code != http.StatusBadRequest {
		t.Errorf("a malformed account name: %d", code)
	}

	code, created := s.do(t, http.MethodPost, path, admin, map[string]any{nameKey: "sync", "expires_at": "2099-01-01T00:00:00Z"})
	if code != http.StatusCreated || created["owner"] != "service:units" || created["owner_kind"] != "service" ||
		created["created_by"] != "admin-sub" || created["expires_at"] != "2099-01-01T00:00:00.000Z" {
		t.Fatalf("POST = %d %v", code, created)
	}

	if code, who := s.do(t, http.MethodGet, "/api/whoami", field[string](t, created, "token"), nil); code != http.StatusOK || who["subject"] != "service:units" {
		t.Errorf("using the service token: %d %v", code, who)
	}

	// The admin's own tokens are apart from the service account's.
	if _, list := s.do(t, http.MethodGet, tokenhttp.APITokensPath, admin, nil); len(field[[]any](t, list, tokensKey)) != 0 {
		t.Errorf("the service token is listed as the admin's: %v", list)
	}

	if code, _ := s.do(t, http.MethodDelete, path+"/"+field[string](t, created, "id"), admin, nil); code != http.StatusNoContent {
		t.Errorf("DELETE = %d", code)
	}
}

// field returns m[key] as a T, failing the test if it is not one.
func field[T any](t *testing.T, m map[string]any, key string) T {
	t.Helper()

	return testutil.As[T](t, m[key])
}
