// Package auth is the bearer-token middleware every TMD service puts in
// front of its API. It accepts:
//
//   - OIDC access tokens (oidcauth), from any route, unless a back-channel
//     logout revoked them;
//   - the service's static API tokens, "tmd_<service>_api_…" (apitoken),
//     except on the MCP endpoint;
//   - the service's MCP tokens, "tmd_<service>_mcp_…" (mcptoken), only on
//     the MCP endpoint and only from the Authorization header.
//
// Any other bearer, including another service's tokens and the opaque
// tokens of before tmd-kit, is answered 401. Tokens come from the
// Authorization header; with Options.AllowQueryToken also from ?token= (OIDC
// and API tokens only), for clients that can't set headers, such as map
// tile URLs and WebSockets.
package auth

import (
	"context"
	"slices"
	"time"

	"github.com/gin-gonic/gin"

	"nilswitt.dev/tmd-kit/oidcauth"
)

// Method is how a principal authenticated.
type Method string

// The methods.
const (
	MethodOIDC     Method = "oidc"
	MethodAPIToken Method = "api_token"
	MethodMCPToken Method = "mcp_token"
	// MethodCertificate is a client certificate that a trusted proxy verified
	// (proxyauth). Middleware never yields it: the service sets it.
	MethodCertificate Method = "client_certificate"
)

// Principal is the caller of a request.
type Principal struct {
	Method Method
	// Subject is the OIDC sub, or a token's owner: a user's sub or
	// "service:<client>".
	Subject string
	// OwnerKind is tokens.OwnerUser or tokens.OwnerService.
	OwnerKind string
	// ReadOnly is set for the access tokens of a read-only issuer.
	ReadOnly bool
	// OIDC is the access token's principal, for MethodOIDC only.
	OIDC *oidcauth.Principal
	// TokenID is the ID of the static token, for the token methods.
	TokenID string
	// Scopes are what an MCP token holds now (see mcptoken).
	Scopes []string
	// ExpiresAt is when the credential expires; zero for never.
	ExpiresAt time.Time
}

// HasScope reports whether an MCP token's principal holds scope. Other
// principals hold no scopes: the service checks their rights itself.
func (p Principal) HasScope(scope string) bool {
	return slices.Contains(p.Scopes, scope)
}

// IsOIDC reports whether p signed in with the OpenID provider with full
// access: what token management requires.
func (p Principal) IsOIDC() bool {
	return p.Method == MethodOIDC && !p.ReadOnly && p.OIDC != nil
}

type principalKey struct{}

// WithPrincipal returns a copy of ctx carrying p.
func WithPrincipal(ctx context.Context, p Principal) context.Context {
	return context.WithValue(ctx, principalKey{}, p)
}

// FromContext returns the principal the middleware stored in ctx.
func FromContext(ctx context.Context) (Principal, bool) {
	p, ok := ctx.Value(principalKey{}).(Principal)
	return p, ok
}

// From returns the principal of the request c.
func From(c *gin.Context) (Principal, bool) {
	return FromContext(c.Request.Context())
}
