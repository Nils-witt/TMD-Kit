package auth

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"nilswitt.dev/tmd-kit/internal/problem"

	"nilswitt.dev/tmd-kit/oidcauth"
	"nilswitt.dev/tmd-kit/tokens"
	"nilswitt.dev/tmd-kit/tokens/mcptoken"
)

// DefaultMCPPath is the MCP endpoint of every service.
const DefaultMCPPath = "/mcp"

// OIDCVerifier verifies access tokens (oidcauth.Verifier).
type OIDCVerifier interface {
	Verify(ctx context.Context, raw string) (oidcauth.Principal, error)
}

// LogoutChecker tells whether a back-channel logout revoked an access token
// (logout.Service).
type LogoutChecker interface {
	Revoked(subject, sid string, issuedAt time.Time) bool
}

// APITokens authenticates static API tokens (apitoken.Service).
type APITokens interface {
	Authenticate(ctx context.Context, raw string) (tokens.Token, error)
}

// MCPTokens authenticates MCP tokens (mcptoken.Service).
type MCPTokens interface {
	Authenticate(ctx context.Context, raw string) (mcptoken.Token, error)
}

// Options configures the middleware.
type Options struct {
	// Service is the short name of the service, e.g. "tiles": only its
	// tokens are accepted.
	Service string
	OIDC    OIDCVerifier
	// Logouts is nil when back-channel logouts are not applied.
	Logouts LogoutChecker
	// APITokens and MCPTokens are nil when the service offers no such
	// tokens.
	APITokens APITokens
	MCPTokens MCPTokens
	// MCPPath defaults to DefaultMCPPath.
	MCPPath string
	// AllowQueryToken also reads ?token= when there is no Authorization
	// header (the tile server's tile URLs and WebSockets).
	AllowQueryToken bool
	Log             *slog.Logger
}

// errRejected is the generic 401: the details go to the log, not to the
// caller probing tokens.
var errRejected = errors.New("auth: rejected")

// Middleware authenticates every request with a bearer token, stores the
// principal in the request context (see From), and answers 401 to a
// request without an accepted token.
func Middleware(opts Options) gin.HandlerFunc {
	if opts.MCPPath == "" {
		opts.MCPPath = DefaultMCPPath
	}

	if opts.Log == nil {
		opts.Log = slog.Default()
	}

	m := &middleware{opts: opts}

	return m.serve
}

type middleware struct {
	opts Options
}

func (m *middleware) serve(c *gin.Context) {
	raw, fromHeader := m.bearer(c)
	if raw == "" {
		unauthorized(c, "a bearer token is required")
		return
	}

	p, err := m.authenticate(c, raw, fromHeader)
	if err != nil {
		if errors.Is(err, errRejected) || errors.Is(err, oidcauth.ErrUnauthenticated) || errors.Is(err, tokens.ErrUnauthenticated) {
			m.opts.Log.DebugContext(c.Request.Context(), "bearer token rejected", "path", c.Request.URL.Path, "error", err)
			unauthorized(c, "the bearer token is not accepted here")

			return
		}

		m.opts.Log.ErrorContext(c.Request.Context(), "authenticating a request failed", "error", err)
		problem.Write(c, http.StatusInternalServerError, "authentication is unavailable")

		return
	}

	c.Request = c.Request.WithContext(WithPrincipal(c.Request.Context(), p))
	c.Next()
}

// bearer returns the request's token and whether it came from the
// Authorization header.
func (m *middleware) bearer(c *gin.Context) (string, bool) {
	if h := c.GetHeader("Authorization"); h != "" {
		scheme, token, ok := strings.Cut(h, " ")
		if !ok || !strings.EqualFold(scheme, "Bearer") {
			return "", true
		}

		return strings.TrimSpace(token), true
	}

	if m.opts.AllowQueryToken && !m.isMCP(c) {
		return c.Query("token"), false
	}

	return "", false
}

func (m *middleware) isMCP(c *gin.Context) bool {
	p := c.Request.URL.Path
	return p == m.opts.MCPPath || strings.HasPrefix(p, m.opts.MCPPath+"/")
}

func (m *middleware) authenticate(c *gin.Context, raw string, fromHeader bool) (Principal, error) {
	switch {
	case tokens.HasKind(raw, m.opts.Service, tokens.KindAPI):
		return m.apiToken(c, raw)
	case tokens.HasKind(raw, m.opts.Service, tokens.KindMCP):
		return m.mcpToken(c, raw, fromHeader)
	case tokens.IsToken(raw) || !oidcauth.LooksLikeJWT(raw):
		return Principal{}, errRejected
	default:
		return m.accessToken(c.Request.Context(), raw)
	}
}

// apiToken accepts a static API token anywhere but on the MCP endpoint.
func (m *middleware) apiToken(c *gin.Context, raw string) (Principal, error) {
	if m.opts.APITokens == nil || m.isMCP(c) {
		return Principal{}, errRejected
	}

	t, err := m.opts.APITokens.Authenticate(c.Request.Context(), raw)
	if err != nil {
		return Principal{}, err
	}

	return tokenPrincipal(MethodAPIToken, t, nil), nil
}

// mcpToken accepts an MCP token on the MCP endpoint only, and from the
// header only: a URL ends up in logs and browser histories.
func (m *middleware) mcpToken(c *gin.Context, raw string, fromHeader bool) (Principal, error) {
	if m.opts.MCPTokens == nil || !m.isMCP(c) || !fromHeader {
		return Principal{}, errRejected
	}

	t, err := m.opts.MCPTokens.Authenticate(c.Request.Context(), raw)
	if err != nil {
		return Principal{}, err
	}

	return tokenPrincipal(MethodMCPToken, t.Token, t.Scopes), nil
}

// accessToken accepts an OIDC access token no logout revoked.
func (m *middleware) accessToken(ctx context.Context, raw string) (Principal, error) {
	op, err := m.opts.OIDC.Verify(ctx, raw)
	if err != nil {
		return Principal{}, err
	}

	if m.opts.Logouts != nil && m.opts.Logouts.Revoked(op.Subject, op.SID, op.IssuedAt) {
		return Principal{}, errRejected
	}

	return Principal{
		Method: MethodOIDC, Subject: op.Subject, OwnerKind: tokens.OwnerUser, ReadOnly: op.ReadOnly, OIDC: &op,
		ExpiresAt: op.ExpiresAt,
	}, nil
}

func tokenPrincipal(m Method, t tokens.Token, scopes []string) Principal {
	p := Principal{Method: m, Subject: t.Owner, OwnerKind: t.OwnerKind, TokenID: t.ID, Scopes: scopes}
	if t.ExpiresAt != nil {
		p.ExpiresAt = *t.ExpiresAt
	}

	return p
}

func unauthorized(c *gin.Context, detail string) {
	c.Header("WWW-Authenticate", `Bearer`)
	problem.Write(c, http.StatusUnauthorized, detail)
}
