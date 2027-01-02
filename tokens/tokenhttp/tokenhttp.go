// Package tokenhttp serves the token routes every TMD service offers, the
// same in each:
//
//	GET    /api/tokens                              the caller's API tokens
//	POST   /api/tokens                              issue one for the caller
//	DELETE /api/tokens/{id}                         revoke one of them
//	GET    /api/mcp-tokens                          the caller's MCP tokens
//	POST   /api/mcp-tokens                          issue one for the caller
//	DELETE /api/mcp-tokens/{id}                     revoke one of them
//	GET    /api/mcp-tokens/scopes                   the scopes a token may get
//	GET    /api/service-accounts/{name}/tokens      a service account's tokens
//	POST   /api/service-accounts/{name}/tokens      issue one for it
//	DELETE /api/service-accounts/{name}/tokens/{id} revoke one of them
//
// Every route needs a sign-in with the OpenID provider with full access
// (auth.Principal.IsOIDC): a static token never manages tokens, so a leaked
// one can't mint more. Owners manage their own tokens only; the service
// account routes are for members of the admin group, who can't manage other
// users' tokens.
//
// A token outlives the access token it was issued with, so whoever steals one
// of those must not get a lasting credential from it: issuing needs a recent
// login (Config.LoginMaxAge), tokens end (Config.MaxLifetime), and every
// change is logged and reported (Options.OnChange).
package tokenhttp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"

	"nilswitt.dev/tmd-kit/auth"
	"nilswitt.dev/tmd-kit/internal/problem"
	"nilswitt.dev/tmd-kit/tokens"
	"nilswitt.dev/tmd-kit/tokens/apitoken"
	"nilswitt.dev/tmd-kit/tokens/mcptoken"
)

// Route prefixes.
//
//nolint:gosec // G101: paths, not credentials
const (
	APITokensPath       = "/api/tokens"
	MCPTokensPath       = "/api/mcp-tokens"
	ServiceAccountsPath = "/api/service-accounts"
)

// timeFormat is how times are written: RFC 3339 in UTC with milliseconds,
// as the API writes them.
const timeFormat = "2006-01-02T15:04:05.000Z07:00"

// maxBody bounds a request body.
const maxBody = 64 << 10

// ProblemLoginRequired is the problem type of the 403 to a caller who must
// sign in again to issue a token.
const ProblemLoginRequired = "urn:universam:problem:login-required"

// Config limits the tokens the routes issue, with the variable names every
// service shares. Its zero value limits nothing.
type Config struct {
	// MaxLifetime is how long a token may be valid, and is without an
	// expires_at; 0 allows tokens that never expire. Tokens issued before it
	// was set keep their expiry.
	MaxLifetime time.Duration `env:"TOKEN_MAX_LIFETIME" envDefault:"8760h"`
	// LoginMaxAge is how long ago the caller may have entered their
	// credentials at the provider (auth_time) to issue a token; 0 does not
	// ask.
	LoginMaxAge time.Duration `env:"TOKEN_LOGIN_MAX_AGE" envDefault:"15m"`
}

// Validate reports a configuration that makes no sense.
func (c Config) Validate() error {
	if c.MaxLifetime < 0 || c.LoginMaxAge < 0 {
		return errors.New("TOKEN_MAX_LIFETIME and TOKEN_LOGIN_MAX_AGE must not be negative")
	}

	return nil
}

// Action is what a Change did.
type Action string

// The actions.
const (
	ActionIssue  Action = "issue"
	ActionRevoke Action = "revoke"
)

// Change is a token issued or revoked through the routes.
type Change struct {
	Action Action
	// Kind is tokens.KindAPI or tokens.KindMCP.
	Kind    string
	TokenID string
	// Owner is the token's owner, By the OIDC sub of the caller.
	Owner string
	By    string
	// Name, ExpiresAt and Scopes are set for ActionIssue only.
	Name      string
	ExpiresAt *time.Time
	Scopes    []string
}

// Options configures the routes.
type Options struct {
	Config

	APITokens *apitoken.Service
	// MCPTokens is nil for a service without MCP tokens: their routes are
	// left out.
	MCPTokens *mcptoken.Service
	// AdminGroup is ADMIN_GROUP: its members manage the service accounts'
	// tokens. Empty: nobody does.
	AdminGroup string
	// ServiceAccount checks a service account's name; an error wrapping
	// tokens.ErrNotFound answers 404. Nil accepts any well-formed name.
	ServiceAccount func(ctx context.Context, name string) error
	// OnChange is called after every change, for the service's audit log. It
	// handles its own errors: the change is made. Nil: changes are only
	// logged.
	OnChange func(ctx context.Context, change Change)
	Log      *slog.Logger
	// Now overrides the clock (tests only).
	Now func() time.Time
}

// Register serves the routes on r, which must be behind auth.Middleware.
func Register(r gin.IRouter, opts Options) {
	if opts.Log == nil {
		opts.Log = slog.Default()
	}

	if opts.Now == nil {
		opts.Now = time.Now
	}

	h := &handler{opts: opts}

	own := r.Group(APITokensPath, h.requireOIDC)
	own.GET("", h.listAPI)
	own.POST("", h.requireRecentLogin, h.createAPI)
	own.DELETE("/:id", h.revokeAPI)

	if opts.MCPTokens != nil {
		mcp := r.Group(MCPTokensPath, h.requireOIDC)
		mcp.GET("", h.listMCP)
		mcp.POST("", h.requireRecentLogin, h.createMCP)
		mcp.GET("/scopes", h.scopes)
		mcp.DELETE("/:id", h.revokeMCP)
	}

	sa := r.Group(ServiceAccountsPath+"/:name/tokens", h.requireOIDC, h.requireAdmin)
	sa.GET("", h.listAPI)
	sa.POST("", h.requireRecentLogin, h.createAPI)
	sa.DELETE("/:id", h.revokeAPI)
}

type handler struct {
	opts Options
}

// ownerKey is where requireAdmin and requireOIDC leave the owner of the
// tokens a request manages.
const ownerKey = "tmd-kit.tokenhttp.owner"

func (h *handler) requireOIDC(c *gin.Context) {
	p, ok := auth.From(c)
	if !ok || !p.IsOIDC() {
		problem.Write(c, http.StatusForbidden, "managing tokens needs a sign-in with the OpenID provider, not a token")
		return
	}

	c.Set(ownerKey, p.Subject)
}

// requireRecentLogin refuses a caller who did not enter their credentials
// lately. Renewing an access token keeps its auth_time, so this also refuses
// whoever stole a refresh token.
func (h *handler) requireRecentLogin(c *gin.Context) {
	p, _ := auth.From(c)
	if !h.loginRequired(p) {
		return
	}

	detail := fmt.Sprintf("sign in again to issue a token: your last login is more than %s ago", h.opts.LoginMaxAge)
	if p.OIDC.AuthTime.IsZero() {
		detail = "issuing tokens needs a recent login, but the OpenID provider does not say when you signed in (auth_time)"
	}

	problem.WriteType(c, http.StatusForbidden, ProblemLoginRequired, detail)
}

func (h *handler) loginRequired(p auth.Principal) bool {
	return h.opts.LoginMaxAge > 0 && h.opts.Now().Sub(p.OIDC.AuthTime) > h.opts.LoginMaxAge
}

func (h *handler) requireAdmin(c *gin.Context) {
	p, _ := auth.From(c)
	if !p.OIDC.InGroup(h.opts.AdminGroup) {
		problem.Write(c, http.StatusForbidden, "managing service accounts is for administrators")
		return
	}

	owner, err := tokens.ServiceOwner(c.Param("name"))
	if err == nil && h.opts.ServiceAccount != nil {
		err = h.opts.ServiceAccount(c.Request.Context(), c.Param("name"))
	}

	if err != nil {
		h.writeError(c, err)
		return
	}

	c.Set(ownerKey, owner)
}

// TokenResponse is a token without its secret.
type TokenResponse struct {
	ID         string  `json:"id"`
	Name       string  `json:"name"`
	Owner      string  `json:"owner"`
	OwnerKind  string  `json:"owner_kind"`
	Hint       string  `json:"hint"`
	CreatedBy  string  `json:"created_by"`
	CreatedAt  string  `json:"created_at"`
	ExpiresAt  *string `json:"expires_at"`
	LastUsedAt *string `json:"last_used_at"`
}

// MCPTokenResponse is an MCP token without its secret.
type MCPTokenResponse struct {
	TokenResponse
	Scopes []string `json:"scopes"`
}

// CreatedResponse is a new token with its secret, returned once.
type CreatedResponse[T any] struct {
	Token T
	// Secret is the token itself.
	Secret string
}

// MarshalJSON flattens the token and adds the secret as "token".
func (r CreatedResponse[T]) MarshalJSON() ([]byte, error) {
	b, err := json.Marshal(r.Token)
	if err != nil {
		return nil, err
	}

	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, err
	}

	m["token"] = r.Secret

	return json.Marshal(m)
}

// CreateRequest is the body of a POST.
type CreateRequest struct {
	Name string `json:"name"`
	// ExpiresAt is null for as long as a token may be valid.
	ExpiresAt *time.Time `json:"expires_at"`
	// Scopes are for MCP tokens only.
	Scopes []string `json:"scopes,omitempty"`
}

// ListResponse is the answer to a GET.
type ListResponse[T any] struct {
	Tokens []T `json:"tokens"`
	// MaxLifetimeSeconds is how long a new token may be valid; null for ever.
	MaxLifetimeSeconds *int64 `json:"max_lifetime_seconds"`
	// LoginRequired: the caller must sign in again to issue one.
	LoginRequired bool `json:"login_required"`
}

func listResponse[T any](h *handler, c *gin.Context, list []T) ListResponse[T] {
	p, _ := auth.From(c)
	out := ListResponse[T]{Tokens: list, LoginRequired: h.loginRequired(p)}

	if h.opts.MaxLifetime > 0 {
		out.MaxLifetimeSeconds = new(int64(h.opts.MaxLifetime / time.Second))
	}

	return out
}

func toResponse(t tokens.Token) TokenResponse {
	return TokenResponse{
		ID: t.ID, Name: t.Name, Owner: t.Owner, OwnerKind: t.OwnerKind, Hint: t.Hint, CreatedBy: t.CreatedBy,
		CreatedAt: t.CreatedAt.UTC().Format(timeFormat), ExpiresAt: formatTime(t.ExpiresAt), LastUsedAt: formatTime(t.LastUsedAt),
	}
}

func toMCPResponse(t mcptoken.Token) MCPTokenResponse {
	scopes := t.Scopes
	if scopes == nil {
		scopes = []string{}
	}

	return MCPTokenResponse{TokenResponse: toResponse(t.Token), Scopes: scopes}
}

func formatTime(t *time.Time) *string {
	if t == nil {
		return nil
	}

	s := t.UTC().Format(timeFormat)

	return &s
}

func (h *handler) listAPI(c *gin.Context) {
	list, err := h.opts.APITokens.List(c.Request.Context(), c.GetString(ownerKey))
	if err != nil {
		h.writeError(c, err)
		return
	}

	c.JSON(http.StatusOK, listResponse(h, c, mapSlice(list, toResponse)))
}

func (h *handler) createAPI(c *gin.Context) {
	req, ok := h.readCreate(c, false)
	if !ok {
		return
	}

	p, _ := auth.From(c)

	t, secret, err := h.opts.APITokens.Issue(c.Request.Context(), apitoken.Spec{
		Owner: c.GetString(ownerKey), Name: req.Name, CreatedBy: p.Subject, ExpiresAt: req.ExpiresAt,
	})
	if err != nil {
		h.writeError(c, err)
		return
	}

	h.issued(c, tokens.KindAPI, t, nil)

	c.Header("Location", c.Request.URL.Path+"/"+t.ID)
	c.JSON(http.StatusCreated, CreatedResponse[TokenResponse]{Token: toResponse(t), Secret: secret})
}

func (h *handler) revokeAPI(c *gin.Context) {
	h.revoke(c, tokens.KindAPI, h.opts.APITokens.Revoke)
}

func (h *handler) listMCP(c *gin.Context) {
	list, err := h.opts.MCPTokens.List(c.Request.Context(), c.GetString(ownerKey))
	if err != nil {
		h.writeError(c, err)
		return
	}

	c.JSON(http.StatusOK, listResponse(h, c, mapSlice(list, toMCPResponse)))
}

func (h *handler) createMCP(c *gin.Context) {
	req, ok := h.readCreate(c, true)
	if !ok {
		return
	}

	p, _ := auth.From(c)

	t, secret, err := h.opts.MCPTokens.Issue(c.Request.Context(), mcptoken.Spec{
		Owner: c.GetString(ownerKey), Name: req.Name, CreatedBy: p.Subject, ExpiresAt: req.ExpiresAt, Scopes: req.Scopes,
	})
	if err != nil {
		h.writeError(c, err)
		return
	}

	h.issued(c, tokens.KindMCP, t.Token, t.Scopes)

	c.Header("Location", c.Request.URL.Path+"/"+t.ID)
	c.JSON(http.StatusCreated, CreatedResponse[MCPTokenResponse]{Token: toMCPResponse(t), Secret: secret})
}

func (h *handler) revokeMCP(c *gin.Context) {
	h.revoke(c, tokens.KindMCP, h.opts.MCPTokens.Revoke)
}

func (h *handler) scopes(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{"scopes": h.opts.MCPTokens.Scopes()})
}

// issued reports a token issued by the request c.
func (h *handler) issued(c *gin.Context, kind string, t tokens.Token, scopes []string) {
	h.changed(c, Change{
		Action: ActionIssue, Kind: kind, TokenID: t.ID, Owner: t.Owner, By: t.CreatedBy, Name: t.Name, ExpiresAt: t.ExpiresAt, Scopes: scopes,
	})
}

func (h *handler) changed(c *gin.Context, change Change) {
	ctx := c.Request.Context()
	h.opts.Log.InfoContext(ctx, "static token changed", "action", change.Action, "kind", change.Kind, "token", change.TokenID,
		"owner", change.Owner, "by", change.By)

	if h.opts.OnChange != nil {
		// The token exists, also if the client is gone.
		h.opts.OnChange(context.WithoutCancel(ctx), change)
	}
}

func (h *handler) revoke(c *gin.Context, kind string, revoke func(ctx context.Context, owner, id string) error) {
	if err := revoke(c.Request.Context(), c.GetString(ownerKey), c.Param("id")); err != nil {
		h.writeError(c, err)
		return
	}

	p, _ := auth.From(c)
	h.changed(c, Change{Action: ActionRevoke, Kind: kind, TokenID: c.Param("id"), Owner: c.GetString(ownerKey), By: p.Subject})
	c.Status(http.StatusNoContent)
}

// readCreate decodes a POST body, refusing unknown fields, scopes on a
// static API token, and an expiry later than MaxLifetime allows, which is
// also that of a token without one.
func (h *handler) readCreate(c *gin.Context, withScopes bool) (CreateRequest, bool) {
	dec := json.NewDecoder(http.MaxBytesReader(c.Writer, c.Request.Body, maxBody))
	dec.DisallowUnknownFields()

	var req CreateRequest
	if err := dec.Decode(&req); err != nil {
		problem.Write(c, http.StatusBadRequest, fmt.Sprintf("invalid body: %v", err))
		return CreateRequest{}, false
	}

	if !withScopes && req.Scopes != nil {
		problem.Write(c, http.StatusBadRequest, "a static API token has no scopes: it acts as its owner")
		return CreateRequest{}, false
	}

	if h.opts.MaxLifetime > 0 {
		latest := h.opts.Now().UTC().Add(h.opts.MaxLifetime).Truncate(time.Microsecond)
		if req.ExpiresAt == nil {
			req.ExpiresAt = &latest
		}

		if req.ExpiresAt.After(latest) {
			problem.Write(c, http.StatusBadRequest, "expires_at is too late: a token may be valid until "+latest.Format(timeFormat))
			return CreateRequest{}, false
		}
	}

	return req, true
}

func (h *handler) writeError(c *gin.Context, err error) {
	switch {
	case errors.Is(err, tokens.ErrInvalid):
		problem.Write(c, http.StatusBadRequest, err.Error())
	case errors.Is(err, tokens.ErrNotFound):
		problem.Write(c, http.StatusNotFound, "not found")
	default:
		h.opts.Log.ErrorContext(c.Request.Context(), "token request failed", "path", c.Request.URL.Path, "error", err)
		problem.Write(c, http.StatusInternalServerError, "the token request failed")
	}
}

func mapSlice[T, U any](in []T, f func(T) U) []U {
	out := make([]U, len(in))
	for i, v := range in {
		out[i] = f(v)
	}

	return out
}
