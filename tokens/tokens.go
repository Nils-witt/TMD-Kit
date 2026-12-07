// Package tokens is the static token feature every TMD service offers:
// static API tokens (package apitoken) and MCP tokens (package mcptoken),
// stored in the service's own PostgreSQL database.
//
// A token is "tmd_<service>_<kind>_<secret>", e.g. "tmd_tiles_api_…": the
// service's short name, the kind ("api" or "mcp") and 32 random bytes in
// base62. The prefix tells the services and secret scanners apart which
// token is whose; only the SHA-256 of the whole token is stored.
//
// This package holds what both kinds share: the format, the tables and
// their migrations (Migrate), and revoking every token of an owner
// (Store.RevokeOwner), which the services do when the API reports a user
// disabled (see userbus).
package tokens

import (
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"math/big"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

// The kinds of token.
const (
	KindAPI = "api"
	KindMCP = "mcp"
)

// The kinds of owner.
const (
	// OwnerUser is a person, owner by the OIDC sub.
	OwnerUser = "user"
	// OwnerService is a service account, owner "service:<client>".
	OwnerService = "service"
)

// servicePrefix starts the owner of a service account.
const servicePrefix = "service:"

const (
	// secretBytes is the entropy of a token's secret.
	secretBytes = 32
	// secretLen is the length of a secret in base62: 256 bits need 43
	// digits. Shorter values are left-padded, so every token of a kind has
	// the same length.
	secretLen = 43
	base62    = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	// hintTail is how many trailing characters a hint shows.
	hintTail = 4
)

// Errors of the token feature. The HTTP handlers map them to statuses.
var (
	// ErrInvalid marks a request that can't be fulfilled as given (400).
	ErrInvalid = errors.New("tokens: invalid")
	// ErrNotFound marks a token that does not exist for its owner (404).
	ErrNotFound = errors.New("tokens: not found")
	// ErrUnauthenticated marks a token that does not authenticate a
	// request: unknown, revoked, expired or of another service (401).
	ErrUnauthenticated = errors.New("tokens: unauthenticated")
)

// serviceName is the format of a service's short name and of a service
// account's client name.
var serviceName = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)

// Prefix is what every token of the kind of service starts with.
func Prefix(service, kind string) string {
	return "tmd_" + service + "_" + kind + "_"
}

// Generate returns a new token of the kind for service.
func Generate(service, kind string) (string, error) {
	if !serviceName.MatchString(service) || (kind != KindAPI && kind != KindMCP) {
		return "", fmt.Errorf("%w: service %q or kind %q", ErrInvalid, service, kind)
	}

	b := make([]byte, secretBytes)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generating a token: %w", err)
	}

	return Prefix(service, kind) + encodeBase62(b), nil
}

func encodeBase62(b []byte) string {
	n := new(big.Int).SetBytes(b)
	base := big.NewInt(int64(len(base62)))
	mod := new(big.Int)

	out := make([]byte, secretLen)
	for i := secretLen - 1; i >= 0; i-- {
		n.DivMod(n, base, mod)
		out[i] = base62[mod.Int64()]
	}

	return string(out)
}

// Hash returns what is stored of token: its SHA-256.
func Hash(token string) []byte {
	sum := sha256.Sum256([]byte(token))
	return sum[:]
}

// Hint returns what a user sees of a stored token to recognise it: the
// prefix and the last characters.
func Hint(token string) string {
	i := strings.LastIndexByte(token, '_')
	if i < 0 || len(token)-i-1 < 2*hintTail {
		return "…"
	}

	return token[:i+1] + "…" + token[len(token)-hintTail:]
}

// HasKind reports whether token looks like a token of the kind for
// service. It checks only the prefix and length: Authenticate checks the
// rest.
func HasKind(token, service, kind string) bool {
	return strings.HasPrefix(token, Prefix(service, kind)) && len(token) == len(Prefix(service, kind))+secretLen
}

// IsToken reports whether raw looks like a token of any TMD service, for
// telling it apart from an OIDC access token.
func IsToken(raw string) bool {
	return strings.HasPrefix(raw, "tmd_")
}

// ServiceOwner returns the owner of the service account client.
func ServiceOwner(client string) (string, error) {
	if !serviceName.MatchString(client) {
		return "", fmt.Errorf("%w: service account name %q: lowercase letters, digits and dashes", ErrInvalid, client)
	}

	return servicePrefix + client, nil
}

// OwnerKindOf returns the owner kind of owner.
func OwnerKindOf(owner string) string {
	if strings.HasPrefix(owner, servicePrefix) {
		return OwnerService
	}

	return OwnerUser
}

// Token is a stored token of either kind, without its secret.
type Token struct {
	ID string
	// Owner is the OIDC sub of a user, or "service:<client>".
	Owner string
	// OwnerKind is OwnerUser or OwnerService, as Owner says.
	OwnerKind string
	Name      string
	// Hint is the prefix and last characters of the token (Hint).
	Hint string
	// CreatedBy is the OIDC sub of who issued the token, or the component
	// that did (e.g. "servicebus").
	CreatedBy string
	CreatedAt time.Time
	// ExpiresAt is nil for a token that never expires.
	ExpiresAt *time.Time
	// LastUsedAt is when the token last authenticated a request, recorded
	// at most once a minute; nil if never.
	LastUsedAt *time.Time
}

// Expired reports whether t has expired at now.
func (t Token) Expired(now time.Time) bool {
	return t.ExpiresAt != nil && !now.Before(*t.ExpiresAt)
}

// maxName bounds a token's name, as the tables do.
const maxName = 200

// CheckSpec validates the name and expiry of a token to issue at now and
// returns the trimmed name.
func CheckSpec(name string, expiresAt *time.Time, now time.Time) (string, error) {
	name = strings.TrimSpace(name)

	switch {
	case name == "":
		return "", fmt.Errorf("%w: name must not be empty", ErrInvalid)
	case utf8.RuneCountInString(name) > maxName:
		return "", fmt.Errorf("%w: name is longer than %d characters", ErrInvalid, maxName)
	case expiresAt != nil && !expiresAt.After(now):
		return "", fmt.Errorf("%w: expires_at must be in the future", ErrInvalid)
	}

	return name, nil
}
