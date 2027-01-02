// Package oidcauth validates the OAuth 2.0 JWT access tokens of the OpenID
// provider (Authentik) in every TMD service, using discovery and each
// issuer's JWKS, and the provider's back-channel logout tokens.
//
// Tokens of three kinds of issuer are accepted:
//
//   - the provider's issuer (OIDC_ISSUER), for the audience OIDC_AUDIENCE;
//   - trusted issuers (OIDC_TRUSTED_ISSUERS), with full access, for the same
//     audience: other applications of the provider whose users act here;
//   - read-only issuers (OIDC_READONLY_ISSUERS), whatever their audience:
//     their principals are ReadOnly, and the service decides which of its
//     routes they may use.
//
// Providers such as Authentik give every application its own issuer and
// signing key, so applications are told apart by issuer. Each token is
// verified against its own issuer's key set, so one issuer's key never
// vouches for a token claiming another issuer.
//
// The issuer signs its ID tokens with the same key and audience as its access
// tokens, and a logout revokes tokens by when they were issued. So a token
// must also carry what only an access token does (scope and azp), and when it
// was issued, at most Options.MaxTokenLifetime before it expires.
package oidcauth

import (
	"cmp"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	gooidc "github.com/coreos/go-oidc/v3/oidc"
)

// ErrUnauthenticated marks a token that is not accepted.
var ErrUnauthenticated = errors.New("oidcauth: unauthenticated")

// supportedAlgs lists the accepted asymmetric signing algorithms. Symmetric
// (HS*) and "none" tokens are rejected.
var supportedAlgs = []string{
	gooidc.RS256, gooidc.RS384, gooidc.RS512,
	gooidc.ES256, gooidc.ES384, gooidc.ES512,
	gooidc.PS256, gooidc.PS384, gooidc.PS512,
	gooidc.EdDSA,
}

// clockLeeway tolerates a provider clock running ahead of this one.
const clockLeeway = time.Minute

// DefaultMaxTokenLifetime is how long an access token may be valid by
// default.
const DefaultMaxTokenLifetime = 24 * time.Hour

// Config is the OIDC part of a service's configuration, with the variable
// names every service shares. Embed it in the service's caarlos0/env Config
// struct and pass Options() to New.
type Config struct {
	Issuer   string `env:"OIDC_ISSUER,required,notEmpty"`
	ClientID string `env:"OIDC_CLIENT_ID,required,notEmpty"`
	// Audience is what access tokens must be issued for; empty is ClientID.
	Audience    string `env:"OIDC_AUDIENCE"`
	GroupsClaim string `env:"OIDC_GROUPS_CLAIM" envDefault:"groups"`
	// TrustedIssuers and ReadOnlyIssuers are comma-separated issuer URLs.
	TrustedIssuers  []string `env:"OIDC_TRUSTED_ISSUERS" envSeparator:","`
	ReadOnlyIssuers []string `env:"OIDC_READONLY_ISSUERS" envSeparator:","`
	// DiscoveryTimeout bounds the discovery of every issuer at startup.
	DiscoveryTimeout time.Duration `env:"OIDC_DISCOVERY_TIMEOUT" envDefault:"15s"`
	// CacheDir keeps the discovery documents and key sets, see Options.
	CacheDir string `env:"OIDC_CACHE_DIR"`
	// MaxTokenLifetime refuses access tokens valid for longer. Logouts must be
	// remembered for longer than this (logout.CheckRetention).
	MaxTokenLifetime time.Duration `env:"OIDC_MAX_TOKEN_LIFETIME" envDefault:"24h"`
}

// Validate reports a configuration that makes no sense.
func (c Config) Validate() error {
	if c.MaxTokenLifetime <= 0 {
		return errors.New("OIDC_MAX_TOKEN_LIFETIME must be positive")
	}

	return nil
}

// Options returns the Options c configures.
func (c Config) Options() Options {
	audience := c.Audience
	if audience == "" {
		audience = c.ClientID
	}

	return Options{
		Issuer: c.Issuer, Audience: audience, ClientID: c.ClientID, GroupsClaim: c.GroupsClaim,
		TrustedIssuers: c.TrustedIssuers, ReadOnlyIssuers: c.ReadOnlyIssuers,
		CacheDir: c.CacheDir, MaxTokenLifetime: c.MaxTokenLifetime,
	}
}

// Options configures a Verifier.
type Options struct {
	Issuer string
	// Audience must be in the aud claim of the access tokens of Issuer and
	// the trusted issuers.
	Audience string
	// ClientID is the audience of back-channel logout tokens, which the
	// provider issues to the client rather than to the API. Empty is
	// Audience.
	ClientID string
	// GroupsClaim names the claim holding the groups; empty is "groups".
	GroupsClaim     string
	TrustedIssuers  []string
	ReadOnlyIssuers []string
	// CacheDir stores every issuer's discovery document and key set, so the
	// service starts and verifies tokens while the provider cannot be
	// reached. Whoever can write there can forge tokens: keep it as private
	// as the keys directory. Empty stores nothing.
	CacheDir string
	// MaxTokenLifetime is how long after its iat an access token may expire;
	// zero is DefaultMaxTokenLifetime. A longer one would outlive the logout
	// that revoked it.
	MaxTokenLifetime time.Duration
	// Log gets the reason the provider's own tokens are refused; nil is
	// slog.Default().
	Log *slog.Logger
	// Now overrides the clock (tests only).
	Now func() time.Time
}

// Endpoints are the provider endpoints published via discovery.
type Endpoints struct {
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	UserinfoEndpoint      string `json:"userinfo_endpoint,omitempty"`
	EndSessionEndpoint    string `json:"end_session_endpoint,omitempty"`
	JWKSURI               string `json:"jwks_uri"`
}

// Principal is the caller an access token names.
type Principal struct {
	// Issuer issued the token; Subject is its sub.
	Issuer   string
	Subject  string
	Username string
	Email    string
	Name     string
	Groups   []string
	// IssuedAt is the token's iat, ExpiresAt its exp. An offline pass has the
	// iat of the access token it was issued for, which logouts revoke it by.
	IssuedAt  time.Time
	ExpiresAt time.Time
	// AuthTime is when the user last entered their credentials (auth_time),
	// zero when the provider does not say. Renewing a token keeps it.
	AuthTime time.Time
	// SID is the provider session (the sid claim), empty when absent.
	SID string
	// ReadOnly is set for the tokens of a read-only issuer.
	ReadOnly bool
	// Claims are all the token's claims.
	Claims map[string]any
}

// InGroup reports whether p is a member of group. An empty group is never
// matched, so an unset admin group grants nobody.
func (p Principal) InGroup(group string) bool {
	return group != "" && slices.Contains(p.Groups, group)
}

// issuer verifies the access tokens of one issuer.
type issuer struct {
	verifier *gooidc.IDTokenVerifier
	readOnly bool
}

// Verifier validates access tokens and logout tokens. It is safe for
// concurrent use.
type Verifier struct {
	issuers map[string]issuer
	// logout verifies back-channel logout tokens (Issuer, ClientID).
	logout      *gooidc.IDTokenVerifier
	endpoints   Endpoints
	groupsClaim string
	maxLifetime time.Duration
	log         *slog.Logger
	now         func() time.Time
	// client fetches discovery documents and key sets.
	client *http.Client
	// isCached: client keeps them on disk (Options.CacheDir).
	isCached bool
	// warned holds the issuers and reasons warnOnce logged.
	warned sync.Map
}

// New discovers every issuer in opts and returns a Verifier. Signing keys
// are fetched lazily and cached and rotated by go-oidc, at most every
// keyFetchInterval. An issuer given
// twice, or as both trusted and read-only, is an error: silently picking one
// would leave the operator guessing which access its tokens get.
func New(ctx context.Context, opts Options) (*Verifier, error) {
	v, err := newVerifier(&opts)
	if err != nil {
		return nil, err
	}

	clientID := opts.ClientID
	if clientID == "" {
		clientID = opts.Audience
	}

	main, err := v.discover(ctx, opts.Issuer)
	if err != nil {
		return nil, fmt.Errorf("oidcauth: discovery for %q: %w", opts.Issuer, err)
	}

	if err := main.Claims(&v.endpoints); err != nil {
		return nil, fmt.Errorf("oidcauth: decoding the discovery document of %q: %w", opts.Issuer, err)
	}

	v.issuers[opts.Issuer] = issuer{verifier: main.Verifier(v.config(opts.Audience))}
	v.logout = main.Verifier(v.config(clientID))

	for _, iss := range opts.TrustedIssuers {
		if err := v.add(ctx, iss, opts.Audience, false); err != nil {
			return nil, err
		}
	}

	for _, iss := range opts.ReadOnlyIssuers {
		if err := v.add(ctx, iss, "", true); err != nil {
			return nil, err
		}
	}

	return v, nil
}

// newVerifier returns a Verifier without issuers.
func newVerifier(opts *Options) (*Verifier, error) {
	if opts.Issuer == "" || opts.Audience == "" {
		return nil, errors.New("oidcauth: issuer and audience must not be empty")
	}

	if opts.MaxTokenLifetime < 0 {
		return nil, errors.New("oidcauth: the maximum token lifetime must not be negative")
	}

	v := &Verifier{
		issuers: map[string]issuer{}, groupsClaim: cmp.Or(opts.GroupsClaim, "groups"),
		maxLifetime: cmp.Or(opts.MaxTokenLifetime, DefaultMaxTokenLifetime), log: opts.Log, now: opts.Now,
		isCached: opts.CacheDir != "",
	}

	if v.log == nil {
		v.log = slog.Default()
	}

	if v.now == nil {
		v.now = time.Now
	}

	next := http.DefaultTransport

	if v.isCached {
		var err error
		if next, err = newDiskCache(opts.CacheDir); err != nil {
			return nil, err
		}
	}

	v.client = &http.Client{Transport: newFetchLimiter(next, v.now)}

	return v, nil
}

// discover reads the discovery document of iss. With a disk cache, that then
// also gets the key set.
func (v *Verifier) discover(ctx context.Context, iss string) (*gooidc.Provider, error) {
	// go-oidc also fetches the key sets with this client.
	p, err := gooidc.NewProvider(gooidc.ClientContext(ctx, v.client), iss)
	if err != nil || !v.isCached {
		return p, err
	}

	return p, warmKeySet(ctx, v.client, p)
}

// config returns the go-oidc config for audience; empty skips the check.
func (v *Verifier) config(audience string) *gooidc.Config {
	return &gooidc.Config{
		ClientID: audience, SkipClientIDCheck: audience == "", SupportedSigningAlgs: supportedAlgs, Now: v.now,
	}
}

func (v *Verifier) add(ctx context.Context, iss, audience string, readOnly bool) error {
	iss = strings.TrimSpace(iss)
	if iss == "" {
		return nil
	}

	if _, ok := v.issuers[iss]; ok {
		return fmt.Errorf("oidcauth: issuer %s is configured twice", iss)
	}

	p, err := v.discover(ctx, iss)
	if err != nil {
		return fmt.Errorf("oidcauth: discovery for %q: %w", iss, err)
	}

	v.issuers[iss] = issuer{verifier: p.Verifier(v.config(audience)), readOnly: readOnly}

	return nil
}

// Endpoints returns the provider endpoints discovered at startup.
func (v *Verifier) Endpoints() Endpoints {
	return v.endpoints
}

// Verify checks the signature, issuer, audience, expiry and not-before of
// rawToken, and that it is an access token of an acceptable lifetime, and
// returns its principal. Failures wrap ErrUnauthenticated.
func (v *Verifier) Verify(ctx context.Context, rawToken string) (Principal, error) {
	// The issuer picks the key set to verify against, so it is read before
	// the signature is checked; its verifier checks it again.
	iss, err := unverifiedIssuer(rawToken)
	if err != nil {
		return Principal{}, fmt.Errorf("%w: %w", ErrUnauthenticated, err)
	}

	is, ok := v.issuers[iss]
	if !ok {
		return Principal{}, fmt.Errorf("%w: token of the unknown issuer %q", ErrUnauthenticated, iss)
	}

	tok, err := is.verifier.Verify(ctx, rawToken)
	if err != nil {
		return Principal{}, fmt.Errorf("%w: %w", ErrUnauthenticated, err)
	}

	var claims map[string]any
	if err := tok.Claims(&claims); err != nil {
		return Principal{}, fmt.Errorf("%w: decoding claims: %w", ErrUnauthenticated, err)
	}

	// Stricter than go-oidc, which allows nbf five minutes.
	if v.now().Add(clockLeeway).Before(timeClaim(claims, "nbf")) {
		return Principal{}, fmt.Errorf("%w: token not valid yet", ErrUnauthenticated)
	}

	if err := v.checkAccessToken(tok, claims); err != nil {
		v.warnOnce(ctx, tok.Issuer, err)
		return Principal{}, fmt.Errorf("%w: %w", ErrUnauthenticated, err)
	}

	return Principal{
		Issuer:    tok.Issuer,
		Subject:   tok.Subject,
		Username:  stringClaim(claims, "preferred_username"),
		Email:     stringClaim(claims, "email"),
		Name:      stringClaim(claims, "name"),
		Groups:    stringsClaim(claims, v.groupsClaim),
		IssuedAt:  tok.IssuedAt,
		ExpiresAt: tok.Expiry,
		AuthTime:  timeClaim(claims, "auth_time"),
		SID:       stringClaim(claims, "sid"),
		ReadOnly:  is.readOnly,
		Claims:    claims,
	}, nil
}

// The reasons checkAccessToken refuses a token the provider signed.
var (
	errNotAccessToken = errors.New("not an access token: it lacks the scope or azp claim")
	errNoIssueTime    = errors.New("the token does not say when it was issued, or names a time to come")
	errTooLongLived   = errors.New("the token is valid for longer than OIDC_MAX_TOKEN_LIFETIME")
)

// checkAccessToken refuses what the provider signed but is no access token a
// logout could revoke. An ID token has the same issuer, audience and key, and
// Authentik gives both the same typ, so only the claims tell them apart.
func (v *Verifier) checkAccessToken(tok *gooidc.IDToken, claims map[string]any) error {
	// RFC 9068 names the client client_id, Authentik and Keycloak azp.
	client := cmp.Or(stringClaim(claims, "azp"), stringClaim(claims, "client_id"))
	if client == "" || stringClaim(claims, "scope") == "" {
		return errNotAccessToken
	}

	// A token from the future would escape the logouts until then.
	if tok.IssuedAt.IsZero() || tok.IssuedAt.After(v.now().Add(clockLeeway)) {
		return errNoIssueTime
	}

	if tok.Expiry.Sub(tok.IssuedAt) > v.maxLifetime {
		return errTooLongLived
	}

	return nil
}

// warnOnce logs why a token the provider signed is refused, once for each
// issuer and reason: it is a setting of the provider that refuses everyone,
// and the caller is not told.
func (v *Verifier) warnOnce(ctx context.Context, iss string, reason error) {
	if _, seen := v.warned.LoadOrStore(iss+" "+reason.Error(), struct{}{}); !seen {
		v.log.WarnContext(ctx, "a token the OpenID provider signed is refused; further ones are not logged", "issuer", iss, "error", reason)
	}
}

// LooksLikeJWT reports whether raw has the shape of a JWS compact
// serialization, telling a JWT apart from an opaque token before verifying
// it.
func LooksLikeJWT(raw string) bool {
	return strings.Count(raw, ".") == 2 && strings.HasPrefix(raw, "eyJ")
}

// unverifiedIssuer reads the iss claim of rawToken without verifying it.
func unverifiedIssuer(rawToken string) (string, error) {
	parts := strings.Split(rawToken, ".")
	if len(parts) != 3 {
		return "", errors.New("not a JWT")
	}

	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", fmt.Errorf("decoding the JWT payload: %w", err)
	}

	var claims struct {
		Issuer string `json:"iss"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil {
		return "", fmt.Errorf("decoding the JWT payload: %w", err)
	}

	return claims.Issuer, nil
}

func stringClaim(claims map[string]any, key string) string {
	s, _ := claims[key].(string)
	return s
}

// timeClaim reads a NumericDate claim, the zero time when it is absent.
func timeClaim(claims map[string]any, key string) time.Time {
	sec, ok := claims[key].(float64)
	if !ok || sec <= 0 {
		return time.Time{}
	}

	return time.Unix(int64(sec), 0)
}

// stringsClaim reads a claim that is either a JSON array of strings or a
// single space-separated string.
func stringsClaim(claims map[string]any, key string) []string {
	out := []string{}

	switch val := claims[key].(type) {
	case []any:
		for _, item := range val {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
	case string:
		out = append(out, strings.Fields(val)...)
	}

	return out
}
