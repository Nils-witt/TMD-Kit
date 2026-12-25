package screentoken

import (
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

const (
	// keyRetryInterval bounds how often forged tokens can make the service
	// ask the API for its key.
	keyRetryInterval = 30 * time.Second

	keyTimeout  = 5 * time.Second
	maxKeyBytes = 16 << 10
)

// Options configures a Verifier.
type Options struct {
	// KeyURL is the absolute URL of the API's KeyHandler. Whoever answers it
	// can forge tokens, so it should be the API's address inside the
	// deployment, or https.
	KeyURL string
	// Client overrides the HTTP client.
	Client *http.Client
	// Now overrides the clock (tests only).
	Now func() time.Time
}

// Verifier verifies the tokens of one API. It gets the public key with the
// first token and again when a signature does not match it, as after the API
// got a new key, so the API need not run when the service starts. It is safe
// for concurrent use.
type Verifier struct {
	opts Options

	mu    sync.Mutex
	key   *rsa.PublicKey
	asked time.Time
}

// NewVerifier returns a Verifier.
func NewVerifier(opts Options) (*Verifier, error) {
	u, err := url.Parse(opts.KeyURL)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, fmt.Errorf("screentoken: the key URL %q is not an absolute http(s) URL", opts.KeyURL)
	}

	if opts.Client == nil {
		opts.Client = &http.Client{Timeout: keyTimeout}
	}

	if opts.Now == nil {
		opts.Now = time.Now
	}

	return &Verifier{opts: opts}, nil
}

// Verify returns what the token raw grants. The error wraps ErrInvalid for a
// token that is not accepted; any other means the key could not be fetched.
func (v *Verifier) Verify(ctx context.Context, raw string) (Grant, error) {
	tok, err := jwt.ParseSigned(raw, []jose.SignatureAlgorithm{jose.RS256})
	if err != nil || !isScreenToken(tok) {
		return Grant{}, fmt.Errorf("%w: not a screen token", ErrInvalid)
	}

	key, err := v.publicKey(ctx, nil)
	if err != nil {
		return Grant{}, err
	}

	var c claims
	if err := tok.Claims(key, &c); err != nil {
		// Signed with another key: the API's may be new.
		if key, err = v.publicKey(ctx, key); err != nil {
			return Grant{}, err
		}

		if err := tok.Claims(key, &c); err != nil {
			return Grant{}, fmt.Errorf("%w: %w", ErrInvalid, err)
		}
	}

	g := Grant{Screen: c.Subject, User: c.User, Maps: slices.Clone(c.Maps)}

	// Validate skips claims that are missing.
	if c.Expiry == nil || c.IssuedAt == nil || !g.complete() {
		return Grant{}, fmt.Errorf("%w: incomplete", ErrInvalid)
	}

	expected := jwt.Expected{Issuer: TokenIssuer, AnyAudience: jwt.Audience{audience}, Time: v.opts.Now()}
	if err := c.ValidateWithLeeway(expected, clockSkew); err != nil {
		return Grant{}, fmt.Errorf("%w: %w", ErrInvalid, err)
	}

	return g, nil
}

// publicKey returns the API's key, fetching it if there is none yet or the
// one there is still stale, but at most every keyRetryInterval.
func (v *Verifier) publicKey(ctx context.Context, stale *rsa.PublicKey) (*rsa.PublicKey, error) {
	v.mu.Lock()
	defer v.mu.Unlock()

	if v.key != nil && v.key != stale {
		return v.key, nil
	}

	now := v.opts.Now()
	if !v.asked.IsZero() && now.Sub(v.asked) < keyRetryInterval {
		if v.key == nil {
			return nil, errors.New("screentoken: the API's public key could not be fetched yet")
		}

		return v.key, nil
	}

	v.asked = now

	key, err := v.fetchKey(ctx)
	if err != nil {
		// The key there is may still be right: the token was not.
		if v.key != nil {
			return v.key, nil
		}

		return nil, err
	}

	v.key = key

	return key, nil
}

func (v *Verifier) fetchKey(ctx context.Context) (*rsa.PublicKey, error) {
	// One request's end must not fail the others waiting for the key.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), keyTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, v.opts.KeyURL, http.NoBody)
	if err != nil {
		return nil, fmt.Errorf("screentoken: %w", err)
	}

	res, err := v.opts.Client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("screentoken: fetching the public key: %w", err)
	}

	defer func() { _ = res.Body.Close() }()

	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("screentoken: fetching the public key: the API answered %d", res.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(res.Body, maxKeyBytes))
	if err != nil {
		return nil, fmt.Errorf("screentoken: reading the public key: %w", err)
	}

	return parsePublicKey(body)
}

func parsePublicKey(data []byte) (*rsa.PublicKey, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("screentoken: the public key is not in PEM format")
	}

	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("screentoken: parsing the public key: %w", err)
	}

	key, ok := parsed.(*rsa.PublicKey)
	if !ok {
		return nil, errors.New("screentoken: the public key is not an RSA key")
	}

	return key, nil
}

func isScreenToken(tok *jwt.JSONWebToken) bool {
	if len(tok.Headers) != 1 {
		return false
	}

	typ, _ := tok.Headers[0].ExtraHeaders[jose.HeaderType].(string)

	return typ == tokenType
}
