// Package offlinepass lets users work with a read-only cache of the stack (a
// vehicle's) while the OpenID provider cannot be reached, so their access
// tokens can be neither renewed nor replaced.
//
// The cloud's API issues a pass to a signed-in user: a JWT signed with the
// API's own key (serverkey). Caches accept it with Verifier, knowing the
// API's public key. Its principal is always read-only.
//
// A pass is a bearer credential nobody can call back while a cache is
// offline: the cache's service must refuse disabled users with
// Options.Refuse, and applies back-channel logouts as for access tokens
// (auth.Options.Logouts), both as far as it has synced them. The cloud must
// not accept passes, and must issue one only for an access token.
package offlinepass

import (
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/google/uuid"

	"nilswitt.dev/tmd-kit/oidcauth"
)

const (
	// DefaultTTL is how long a pass is valid.
	DefaultTTL = 24 * time.Hour

	// TokenIssuer is the iss claim of every pass, for a service that picks
	// the verifier of a token by it. It and tokenType tell a pass apart from
	// every other JWT signed with a server key, such as the sync requests.
	TokenIssuer = "tmd-offline-pass" //nolint:gosec // G101: an issuer name

	audience  = "tmd-cache"
	tokenType = "tmd-offline-pass+jwt" //nolint:gosec // G101: a media type

	clockSkew = time.Minute
)

// claims is the wire format, pinned by TestContract_PassFormat: caches and cloud
// are updated at different times.
type claims struct {
	jwt.Claims

	// OIDCIssuer is the issuer of the access token the pass was issued for.
	OIDCIssuer string `json:"oidc_iss"`
	// OIDCIssuedAt is the iat of that access token, which a logout revokes the
	// pass by. Clouds before this claim leave it out.
	OIDCIssuedAt *jwt.NumericDate `json:"oidc_iat,omitempty"`
	SID          string           `json:"sid,omitempty"`
	Username     string           `json:"preferred_username"`
	Email        string           `json:"email,omitempty"`
	Name         string           `json:"name,omitempty"`
	Groups       []string         `json:"groups"`
}

// Issuer issues passes.
type Issuer struct {
	signer jose.Signer
	ttl    time.Duration
	now    func() time.Time
}

// NewIssuer returns an Issuer signing with key; a ttl of 0 is DefaultTTL.
func NewIssuer(key *rsa.PrivateKey, ttl time.Duration) (*Issuer, error) {
	if ttl < 0 {
		return nil, errors.New("offlinepass: negative ttl")
	}

	if ttl == 0 {
		ttl = DefaultTTL
	}

	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key}, (&jose.SignerOptions{}).WithType(tokenType))
	if err != nil {
		return nil, fmt.Errorf("offlinepass: creating the signer: %w", err)
	}

	return &Issuer{signer: signer, ttl: ttl, now: time.Now}, nil
}

// Issue returns a pass for p, the principal of a valid access token, and
// when it expires.
func (i *Issuer) Issue(p *oidcauth.Principal) (raw string, expires time.Time, err error) {
	if p.Subject == "" {
		return "", time.Time{}, errors.New("offlinepass: principal without a subject")
	}

	now := i.now().Truncate(time.Second)
	expires = now.Add(i.ttl)

	var accessTokenIssued *jwt.NumericDate
	if !p.IssuedAt.IsZero() {
		accessTokenIssued = jwt.NewNumericDate(p.IssuedAt)
	}

	raw, err = jwt.Signed(i.signer).Claims(claims{
		ID: uuid.NewString(), Issuer: TokenIssuer, Subject: p.Subject, Audience: jwt.Audience{audience},
		IssuedAt: jwt.NewNumericDate(now), Expiry: jwt.NewNumericDate(expires),
		OIDCIssuer: p.Issuer, OIDCIssuedAt: accessTokenIssued, SID: p.SID, Username: p.Username, Email: p.Email, Name: p.Name,
		Groups: append([]string{}, p.Groups...),
	}).Serialize()
	if err != nil {
		return "", time.Time{}, fmt.Errorf("offlinepass: signing: %w", err)
	}

	return raw, expires, nil
}

// OIDCVerifier verifies access tokens (oidcauth.Verifier).
type OIDCVerifier interface {
	Verify(ctx context.Context, raw string) (oidcauth.Principal, error)
}

// Options configures a Verifier.
type Options struct {
	// PublicKeyPEM is the public key of the cloud's API
	// (serverkey.PublicKeyPEM).
	PublicKeyPEM string
	// OIDC verifies every token that is not a pass; nil refuses them.
	OIDC OIDCVerifier
	// Refuse reports whether the user of a valid pass may no longer sign in.
	// Required: it is the only way to lock a user out before the pass ends.
	Refuse func(ctx context.Context, p *oidcauth.Principal) (bool, error)
	// Now overrides the clock (tests only).
	Now func() time.Time
}

// Verifier accepts passes besides access tokens. It fits auth.Options.OIDC.
type Verifier struct {
	key  *rsa.PublicKey
	opts Options
}

// NewVerifier returns a Verifier for a cache.
func NewVerifier(opts Options) (*Verifier, error) {
	if opts.Refuse == nil {
		return nil, errors.New("offlinepass: Refuse is required")
	}

	block, _ := pem.Decode([]byte(opts.PublicKeyPEM))
	if block == nil {
		return nil, errors.New("offlinepass: the public key is not a pem file")
	}

	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("offlinepass: parsing the public key: %w", err)
	}

	key, ok := parsed.(*rsa.PublicKey)
	if !ok {
		return nil, errors.New("offlinepass: the public key is not an rsa key")
	}

	if opts.Now == nil {
		opts.Now = time.Now
	}

	return &Verifier{key: key, opts: opts}, nil
}

// Verify returns the principal of a pass, read-only, or else what
// Options.OIDC says. A token that is not accepted wraps
// oidcauth.ErrUnauthenticated.
func (v *Verifier) Verify(ctx context.Context, raw string) (oidcauth.Principal, error) {
	tok, err := jwt.ParseSigned(raw, []jose.SignatureAlgorithm{jose.RS256})
	if err != nil || !isPass(tok) {
		if v.opts.OIDC == nil {
			return oidcauth.Principal{}, fmt.Errorf("%w: not an offline pass", oidcauth.ErrUnauthenticated)
		}

		return v.opts.OIDC.Verify(ctx, raw)
	}

	var c claims
	if err := tok.Claims(v.key, &c); err != nil {
		return oidcauth.Principal{}, fmt.Errorf("%w: offline pass: %w", oidcauth.ErrUnauthenticated, err)
	}

	// Validate skips claims that are missing.
	if c.Expiry == nil || c.IssuedAt == nil || c.Subject == "" {
		return oidcauth.Principal{}, fmt.Errorf("%w: incomplete offline pass", oidcauth.ErrUnauthenticated)
	}

	expected := jwt.Expected{Issuer: TokenIssuer, AnyAudience: jwt.Audience{audience}, Time: v.opts.Now()}
	if err := c.ValidateWithLeeway(expected, clockSkew); err != nil {
		return oidcauth.Principal{}, fmt.Errorf("%w: offline pass: %w", oidcauth.ErrUnauthenticated, err)
	}

	// By the access token's time, so a pass issued just before its logout
	// reached the cloud is revoked too.
	issuedAt := c.IssuedAt.Time()
	if c.OIDCIssuedAt != nil {
		issuedAt = c.OIDCIssuedAt.Time()
	}

	p := oidcauth.Principal{
		Issuer: c.OIDCIssuer, Subject: c.Subject, Username: c.Username, Email: c.Email, Name: c.Name,
		Groups: slices.Clone(c.Groups), IssuedAt: issuedAt, ExpiresAt: c.Expiry.Time(), SID: c.SID, ReadOnly: true,
		Claims: map[string]any{},
	}

	refused, err := v.opts.Refuse(ctx, &p)
	if err != nil {
		return oidcauth.Principal{}, fmt.Errorf("offlinepass: checking the user: %w", err)
	}

	if refused {
		return oidcauth.Principal{}, fmt.Errorf("%w: the user of the offline pass is refused", oidcauth.ErrUnauthenticated)
	}

	return p, nil
}

func isPass(tok *jwt.JSONWebToken) bool {
	if len(tok.Headers) != 1 {
		return false
	}

	typ, _ := tok.Headers[0].ExtraHeaders[jose.HeaderType].(string)

	return typ == tokenType
}
