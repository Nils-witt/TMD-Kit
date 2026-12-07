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

// Options configures the routes.
type Options struct {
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
	Log            *slog.Logger
}

// Register serves the routes on r, which must be behind auth.Middleware.
func Register(r gin.IRouter, opts Options) {
	if opts.Log == nil {
		opts.Log = slog.Default()
	}

	h := &handler{opts: opts}

	own := r.Group(APITokensPath, h.requireOIDC)
	own.GET("", h.listAPI)
	own.POST("", h.createAPI)
	own.DELETE("/:id", h.revokeAPI)

	if opts.MCPTokens != nil {
		mcp := r.Group(MCPTokensPath, h.requireOIDC)
		mcp.GET("", h.listMCP)
		mcp.POST("", h.createMCP)
		mcp.GET("/scopes", h.scopes)
		mcp.DELETE("/:id", h.revokeMCP)
	}

	sa := r.Group(ServiceAccountsPath+"/:name/tokens", h.requireOIDC, h.requireAdmin)
	sa.GET("", h.listAPI)
	sa.POST("", h.createAPI)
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
	Name      string     `json:"name"`
	ExpiresAt *time.Time `json:"expires_at"`
	// Scopes are for MCP tokens only.
	Scopes []string `json:"scopes,omitempty"`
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

	c.JSON(http.StatusOK, gin.H{"tokens": mapSlice(list, toResponse)})
}

func (h *handler) createAPI(c *gin.Context) {
	req, ok := readCreate(c, false)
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

	c.Header("Location", c.Request.URL.Path+"/"+t.ID)
	c.JSON(http.StatusCreated, CreatedResponse[TokenResponse]{Token: toResponse(t), Secret: secret})
}

func (h *handler) revokeAPI(c *gin.Context) {
	h.revoke(c, h.opts.APITokens.Revoke)
}

func (h *handler) listMCP(c *gin.Context) {
	list, err := h.opts.MCPTokens.List(c.Request.Context(), c.GetString(ownerKey))
	if err != nil {
		h.writeError(c, err)
		return
	}

	c.JSON(http.StatusOK, gin.H{"tokens": mapSlice(list, toMCPResponse)})
}

func (h *handler) createMCP(c *gin.Context) {
	req, ok := readCreate(c, true)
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

	c.Header("Location", c.Request.URL.Path+"/"+t.ID)
	c.JSON(http.StatusCreated, CreatedResponse[MCPTokenResponse]{Token: toMCPResponse(t), Secret: secret})
}

func (h *handler) revokeMCP(c *gin.Context) {
	h.revoke(c, h.opts.MCPTokens.Revoke)
}

func (h *handler) scopes(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{"scopes": h.opts.MCPTokens.Scopes()})
}

func (h *handler) revoke(c *gin.Context, revoke func(ctx context.Context, owner, id string) error) {
	if err := revoke(c.Request.Context(), c.GetString(ownerKey), c.Param("id")); err != nil {
		h.writeError(c, err)
		return
	}

	c.Status(http.StatusNoContent)
}

// readCreate decodes a POST body, refusing unknown fields, and scopes on a
// static API token.
func readCreate(c *gin.Context, withScopes bool) (CreateRequest, bool) {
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
