package auth_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"nilswitt.dev/tmd-kit/auth"
	"nilswitt.dev/tmd-kit/oidcauth"
	"nilswitt.dev/tmd-kit/tokens"
	"nilswitt.dev/tmd-kit/tokens/mcptoken"
)

const (
	service  = "tiles"
	dataPath = "/api/data"
	mcpPath  = auth.DefaultMCPPath
)

// jwt has the shape of a JWT; fakeOIDC accepts it.
const jwt = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ4In0.sig"

type fakeOIDC struct{ readOnly bool }

func (f fakeOIDC) Verify(_ context.Context, raw string) (oidcauth.Principal, error) {
	if raw != jwt {
		return oidcauth.Principal{}, oidcauth.ErrUnauthenticated
	}

	return oidcauth.Principal{Subject: "alice-sub", SID: "s1", ReadOnly: f.readOnly}, nil
}

type fakeLogouts struct{ revoked bool }

func (f fakeLogouts) Revoked(string, string, time.Time) bool { return f.revoked }

type fakeTokens struct {
	api, mcp string
	err      error
}

func (f fakeTokens) Authenticate(_ context.Context, raw string) (tokens.Token, error) {
	if f.err != nil {
		return tokens.Token{}, f.err
	}

	if raw != f.api {
		return tokens.Token{}, tokens.ErrUnauthenticated
	}

	return tokens.Token{ID: "t1", Owner: "service:units", OwnerKind: tokens.OwnerService}, nil
}

type fakeMCP struct{ fakeTokens }

func (f fakeMCP) Authenticate(_ context.Context, raw string) (mcptoken.Token, error) {
	if raw != f.mcp {
		return mcptoken.Token{}, tokens.ErrUnauthenticated
	}

	return mcptoken.Token{ID: "m1", Owner: "alice-sub", OwnerKind: tokens.OwnerUser, Scopes: []string{"maps:read"}}, nil
}

func mustToken(t *testing.T, svc, kind string) string {
	t.Helper()

	tok, err := tokens.Generate(svc, kind)
	if err != nil {
		t.Fatal(err)
	}

	return tok
}

// newEngine serves the principal as JSON on /api/data and /mcp.
func newEngine(opts auth.Options) *gin.Engine {
	gin.SetMode(gin.TestMode)

	r := gin.New()
	r.Use(auth.Middleware(opts))

	echo := func(c *gin.Context) {
		p, _ := auth.From(c)
		c.JSON(http.StatusOK, p)
	}
	r.GET(dataPath, echo)
	r.POST(mcpPath, echo)

	return r
}

type request struct {
	method, path, header, query string
}

func serve(t *testing.T, r http.Handler, req request) (int, auth.Principal) {
	t.Helper()

	target := req.path
	if req.query != "" {
		target += "?token=" + url.QueryEscape(req.query)
	}

	hr := httptest.NewRequestWithContext(t.Context(), req.method, target, http.NoBody)
	if req.header != "" {
		hr.Header.Set("Authorization", req.header)
	}

	w := httptest.NewRecorder()
	r.ServeHTTP(w, hr)

	var p auth.Principal
	if w.Code == http.StatusOK {
		if err := json.Unmarshal(w.Body.Bytes(), &p); err != nil {
			t.Fatal(err)
		}
	} else if w.Code == http.StatusUnauthorized && w.Header().Get("WWW-Authenticate") != "Bearer" {
		t.Errorf("401 without WWW-Authenticate: Bearer")
	}

	return w.Code, p
}

func TestMiddleware(t *testing.T) {
	t.Parallel()

	api, mcp := mustToken(t, service, tokens.KindAPI), mustToken(t, service, tokens.KindMCP)
	ft := fakeTokens{api: api, mcp: mcp}
	opts := auth.Options{Service: service, OIDC: fakeOIDC{}, APITokens: ft, MCPTokens: fakeMCP{ft}}

	withQuery := opts
	withQuery.AllowQueryToken = true

	strict, lenient := newEngine(opts), newEngine(withQuery)

	tests := []struct {
		name       string
		engine     http.Handler
		req        request
		want       int
		wantMethod auth.Method
	}{
		{"no token", strict, request{http.MethodGet, dataPath, "", ""}, http.StatusUnauthorized, ""},
		{"basic auth", strict, request{http.MethodGet, dataPath, "Basic YTpi", ""}, http.StatusUnauthorized, ""},
		{"oidc", strict, request{http.MethodGet, dataPath, "Bearer " + jwt, ""}, http.StatusOK, auth.MethodOIDC},
		{"oidc on mcp", strict, request{http.MethodPost, mcpPath, "bearer " + jwt, ""}, http.StatusOK, auth.MethodOIDC},
		{"bad jwt", strict, request{http.MethodGet, dataPath, "Bearer " + jwt + "x", ""}, http.StatusUnauthorized, ""},
		{"api token", strict, request{http.MethodGet, dataPath, "Bearer " + api, ""}, http.StatusOK, auth.MethodAPIToken},
		{"api token on mcp", strict, request{http.MethodPost, mcpPath, "Bearer " + api, ""}, http.StatusUnauthorized, ""},
		{"mcp token on mcp", strict, request{http.MethodPost, mcpPath, "Bearer " + mcp, ""}, http.StatusOK, auth.MethodMCPToken},
		{"mcp token elsewhere", strict, request{http.MethodGet, dataPath, "Bearer " + mcp, ""}, http.StatusUnauthorized, ""},
		{"other service's token", strict, request{http.MethodGet, dataPath, "Bearer " + mustToken(t, "units", tokens.KindAPI), ""}, http.StatusUnauthorized, ""},
		{"legacy opaque token", strict, request{http.MethodGet, dataPath, "Bearer tsapi_0123456789abcdef", ""}, http.StatusUnauthorized, ""},
		{"query token, not allowed", strict, request{http.MethodGet, dataPath, "", api}, http.StatusUnauthorized, ""},
		{"query api token", lenient, request{http.MethodGet, dataPath, "", api}, http.StatusOK, auth.MethodAPIToken},
		{"query oidc token", lenient, request{http.MethodGet, dataPath, "", jwt}, http.StatusOK, auth.MethodOIDC},
		{"query mcp token on mcp", lenient, request{http.MethodPost, mcpPath, "", mcp}, http.StatusUnauthorized, ""},
		{"query mcp token elsewhere", lenient, request{http.MethodGet, dataPath, "", mcp}, http.StatusUnauthorized, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			code, p := serve(t, tt.engine, tt.req)
			if code != tt.want || p.Method != tt.wantMethod {
				t.Errorf("got %d %q, want %d %q", code, p.Method, tt.want, tt.wantMethod)
			}
		})
	}
}

func TestMiddleware_Principals(t *testing.T) {
	t.Parallel()

	api, mcp := mustToken(t, service, tokens.KindAPI), mustToken(t, service, tokens.KindMCP)
	ft := fakeTokens{api: api, mcp: mcp}
	r := newEngine(auth.Options{Service: service, OIDC: fakeOIDC{readOnly: true}, APITokens: ft, MCPTokens: fakeMCP{ft}})

	if _, p := serve(t, r, request{http.MethodGet, dataPath, "Bearer " + jwt, ""}); p.Subject != "alice-sub" || !p.ReadOnly || p.IsOIDC() || p.OIDC == nil {
		t.Errorf("read-only oidc principal %+v", p)
	}

	if _, p := serve(t, r, request{http.MethodGet, dataPath, "Bearer " + api, ""}); p.Subject != "service:units" || p.OwnerKind != tokens.OwnerService || p.TokenID != "t1" || p.IsOIDC() {
		t.Errorf("api token principal %+v", p)
	}

	if _, p := serve(t, r, request{http.MethodPost, mcpPath, "Bearer " + mcp, ""}); !p.HasScope("maps:read") || p.HasScope("maps:write") || p.TokenID != "m1" {
		t.Errorf("mcp token principal %+v", p)
	}
}

func TestMiddleware_Failures(t *testing.T) {
	t.Parallel()

	api := mustToken(t, service, tokens.KindAPI)

	// A logout revoked the access token.
	r := newEngine(auth.Options{Service: service, OIDC: fakeOIDC{}, Logouts: fakeLogouts{revoked: true}})
	if code, _ := serve(t, r, request{http.MethodGet, dataPath, "Bearer " + jwt, ""}); code != http.StatusUnauthorized {
		t.Errorf("revoked access token: %d", code)
	}

	// A service without API tokens refuses them.
	if code, _ := serve(t, r, request{http.MethodGet, dataPath, "Bearer " + api, ""}); code != http.StatusUnauthorized {
		t.Errorf("api token without APITokens: %d", code)
	}

	// The database is down: not the caller's fault.
	r = newEngine(auth.Options{Service: service, OIDC: fakeOIDC{}, APITokens: fakeTokens{err: errors.New("db down")}})
	if code, _ := serve(t, r, request{http.MethodGet, dataPath, "Bearer " + api, ""}); code != http.StatusInternalServerError {
		t.Errorf("failing token store: %d, want 500", code)
	}
}
