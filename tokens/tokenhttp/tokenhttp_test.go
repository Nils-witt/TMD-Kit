package tokenhttp_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"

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
	adminSub  = "admin-sub"

	tokenName    = "sync"
	unitsAccount = "service:units"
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

func newStack(t *testing.T, configure ...func(*tokenhttp.Options)) *stack {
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

	opts := tokenhttp.Options{APITokens: api, MCPTokens: mcp, AdminGroup: admins}
	for _, f := range configure {
		f(&opts)
	}

	tokenhttp.Register(authed, opts)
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
	admin, user := s.user(t, adminSub, "users", admins), s.user(t, "alice-sub", "users")
	path := tokenhttp.ServiceAccountsPath + "/units/tokens"

	if code, _ := s.do(t, http.MethodPost, path, user, map[string]any{nameKey: tokenName}); code != http.StatusForbidden {
		t.Errorf("a user issued a service token: %d", code)
	}

	if code, _ := s.do(t, http.MethodGet, tokenhttp.ServiceAccountsPath+"/Bad_Name/tokens", admin, nil); code != http.StatusBadRequest {
		t.Errorf("a malformed account name: %d", code)
	}

	code, created := s.do(t, http.MethodPost, path, admin, map[string]any{nameKey: tokenName, "expires_at": "2099-01-01T00:00:00Z"})
	if code != http.StatusCreated || created["owner"] != unitsAccount || created["owner_kind"] != "service" ||
		created["created_by"] != adminSub || created["expires_at"] != "2099-01-01T00:00:00.000Z" {
		t.Fatalf("POST = %d %v", code, created)
	}

	if code, who := s.do(t, http.MethodGet, "/api/whoami", field[string](t, created, "token"), nil); code != http.StatusOK || who["subject"] != unitsAccount {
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

func TestMaxLifetime(t *testing.T) {
	t.Parallel()

	now := time.Now().UTC().Truncate(time.Second)
	s := newStack(t, func(o *tokenhttp.Options) {
		o.MaxLifetime, o.Now = 24*time.Hour, func() time.Time { return now }
	})
	admin := s.user(t, adminSub, admins)
	latest := now.Add(24 * time.Hour).Format("2006-01-02T15:04:05.000Z07:00")

	for path, scopes := range map[string][]string{
		tokenhttp.APITokensPath: nil, tokenhttp.MCPTokensPath: {addrRead}, tokenhttp.ServiceAccountsPath + "/units/tokens": nil,
	} {
		body := func(expires any) map[string]any {
			m := map[string]any{nameKey: "x", "expires_at": expires}
			if scopes != nil {
				m[scopesKey] = scopes
			}

			return m
		}

		if code, created := s.do(t, http.MethodPost, path, admin, body(nil)); code != http.StatusCreated || created["expires_at"] != latest {
			t.Errorf("%s without an expiry: %d %v, want one at %s", path, code, created, latest)
		}

		if code, _ := s.do(t, http.MethodPost, path, admin, body(now.Add(time.Hour))); code != http.StatusCreated {
			t.Errorf("%s within the limit: %d", path, code)
		}

		if code, _ := s.do(t, http.MethodPost, path, admin, body(now.Add(25*time.Hour))); code != http.StatusBadRequest {
			t.Errorf("%s beyond the limit: %d", path, code)
		}

		if code, list := s.do(t, http.MethodGet, path, admin, nil); code != http.StatusOK || list["max_lifetime_seconds"] != float64(86400) {
			t.Errorf("%s list: %d %v", path, code, list)
		}
	}
}

func TestRecentLogin(t *testing.T) {
	t.Parallel()

	s := newStack(t, func(o *tokenhttp.Options) { o.LoginMaxAge = 15 * time.Minute })

	for name, tt := range map[string]struct {
		authTime any
		allowed  bool
	}{
		"just now":     {time.Now().Unix(), true},
		"an hour ago":  {time.Now().Add(-time.Hour).Unix(), false},
		"not told":     {nil, false},
		"not a number": {"now", false},
	} {
		c := s.idp.Claims()
		c["sub"], c["groups"], c["auth_time"] = adminSub, []string{admins}, tt.authTime
		token := s.idp.Token(t, c)

		for path, scopes := range map[string][]string{
			tokenhttp.APITokensPath: nil, tokenhttp.MCPTokensPath: {addrRead}, tokenhttp.ServiceAccountsPath + "/units/tokens": nil,
		} {
			body := map[string]any{nameKey: "x"}
			if scopes != nil {
				body[scopesKey] = scopes
			}

			code, got := s.do(t, http.MethodPost, path, token, body)
			if tt.allowed && code != http.StatusCreated {
				t.Errorf("%s: POST %s = %d %v", name, path, code, got)
			}

			if !tt.allowed && (code != http.StatusForbidden || got["type"] != tokenhttp.ProblemLoginRequired) {
				t.Errorf("%s: POST %s = %d %v, want to sign in again", name, path, code, got)
			}

			if code, list := s.do(t, http.MethodGet, path, token, nil); code != http.StatusOK || list["login_required"] != !tt.allowed {
				t.Errorf("%s: GET %s = %d %v", name, path, code, list)
			}
		}
	}
}

func TestOnChange(t *testing.T) {
	t.Parallel()

	var changes []tokenhttp.Change

	s := newStack(t, func(o *tokenhttp.Options) {
		o.OnChange = func(_ context.Context, c tokenhttp.Change) { changes = append(changes, c) }
	})
	admin := s.user(t, adminSub, admins)
	path := tokenhttp.ServiceAccountsPath + "/units/tokens"

	_, created := s.do(t, http.MethodPost, path, admin, map[string]any{nameKey: tokenName})
	id := field[string](t, created, "id")
	s.do(t, http.MethodPost, tokenhttp.MCPTokensPath, admin, map[string]any{nameKey: "refused"})
	s.do(t, http.MethodDelete, path+"/"+id, admin, nil)

	want := []tokenhttp.Change{
		{Action: tokenhttp.ActionIssue, Kind: tokens.KindAPI, TokenID: id, Owner: unitsAccount, By: adminSub, Name: tokenName},
		{Action: tokenhttp.ActionRevoke, Kind: tokens.KindAPI, TokenID: id, Owner: unitsAccount, By: adminSub},
	}
	if !reflect.DeepEqual(changes, want) {
		t.Errorf("changes = %+v, want %+v", changes, want)
	}
}

// field returns m[key] as a T, failing the test if it is not one.
func field[T any](t *testing.T, m map[string]any, key string) T {
	t.Helper()

	return testutil.As[T](t, m[key])
}
