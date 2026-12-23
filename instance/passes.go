package instance

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"

	"nilswitt.dev/tmd-kit/offlinepass"
	"nilswitt.dev/tmd-kit/oidcauth"
)

const (
	// mePath is the API's route that answers 401 to a token it refuses.
	mePath = "/auth/me"
	// passFresh is how long an answer of the API about a pass is used, so how
	// long a user who was disabled can go on.
	passFresh = time.Minute
	// passStale is how long a pass stays accepted while the API does not
	// answer: enough for a restart.
	passStale = 10 * time.Minute
	// passTimeout bounds asking the API.
	passTimeout = 5 * time.Second
)

// TokenVerifier verifies the tokens a cache's service accepts: the offline
// passes of the cloud besides the provider's access tokens. The service has no
// list of users, so it asks the API of its stack whether the holder of a pass
// may still sign in. It fits auth.Options.OIDC.
type TokenVerifier struct {
	passes *offlinepass.Verifier
	oidc   offlinepass.OIDCVerifier
	api    string
	client *http.Client
	now    func() time.Time

	mu    sync.Mutex
	known map[[sha256.Size]byte]passAnswer
}

// passAnswer is what the API said about a pass.
type passAnswer struct {
	at      time.Time
	refused bool
}

// NewTokenVerifier returns a TokenVerifier for a cache with the validated cfg.
// oidc verifies the access tokens; nil refuses them.
func NewTokenVerifier(cfg *Config, oidc offlinepass.OIDCVerifier) (*TokenVerifier, error) {
	key, err := cfg.CloudPublicKey()
	if err != nil {
		return nil, err
	}

	passes, err := offlinepass.NewVerifier(offlinepass.Options{
		PublicKeyPEM: key,
		// Verify asks the API afterwards: it needs the pass itself.
		Refuse: func(context.Context, *oidcauth.Principal) (bool, error) { return false, nil },
	})
	if err != nil {
		return nil, fmt.Errorf("CLOUD_PUBLIC_KEY_FILE: %w", err)
	}

	return &TokenVerifier{
		passes: passes, oidc: oidc, api: cfg.APIURL, now: time.Now, known: map[[sha256.Size]byte]passAnswer{},
		client: &http.Client{
			Timeout: passTimeout,
			// The pass is for the API only.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

// Verify returns the principal of a pass, read-only, or of an access token. A
// token that is not accepted wraps oidcauth.ErrUnauthenticated.
func (v *TokenVerifier) Verify(ctx context.Context, raw string) (oidcauth.Principal, error) {
	p, passErr := v.passes.Verify(ctx, raw)
	if passErr != nil {
		if v.oidc == nil {
			return oidcauth.Principal{}, passErr //nolint:wrapcheck // names the pass
		}

		p, err := v.oidc.Verify(ctx, raw)
		if err != nil {
			return oidcauth.Principal{}, fmt.Errorf("%w; as an offline pass: %w", err, passErr)
		}

		return p, nil
	}

	refused, err := v.refused(ctx, raw)
	if err != nil {
		return oidcauth.Principal{}, fmt.Errorf("instance: asking the api about an offline pass: %w", err)
	}

	if refused {
		return oidcauth.Principal{}, fmt.Errorf("%w: the api refuses the offline pass", oidcauth.ErrUnauthenticated)
	}

	return p, nil
}

// refused asks the API about a pass with a valid signature, unless it did
// lately.
func (v *TokenVerifier) refused(ctx context.Context, raw string) (bool, error) {
	id := sha256.Sum256([]byte(raw))

	v.mu.Lock()
	last, ok := v.known[id]
	v.mu.Unlock()

	if ok && v.now().Sub(last.at) < passFresh {
		return last.refused, nil
	}

	refused, err := v.ask(ctx, raw)
	if err != nil {
		if ok && v.now().Sub(last.at) < passStale {
			return last.refused, nil
		}

		return false, err
	}

	v.mu.Lock()
	defer v.mu.Unlock()

	now := v.now()
	for k, a := range v.known {
		if now.Sub(a.at) >= passStale {
			delete(v.known, k)
		}
	}

	v.known[id] = passAnswer{at: now, refused: refused}

	return refused, nil
}

func (v *TokenVerifier) ask(ctx context.Context, raw string) (refused bool, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, v.api+mePath, http.NoBody)
	if err != nil {
		return false, fmt.Errorf("INSTANCE_API_URL: %w", err)
	}

	req.Header.Set("Authorization", "Bearer "+raw)

	res, err := v.client.Do(req)
	if err != nil {
		return false, err //nolint:wrapcheck // names the URL
	}

	defer func() { err = errors.Join(err, res.Body.Close()) }()

	// Read, so the connection is used again.
	_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 1<<16))

	switch res.StatusCode {
	case http.StatusOK:
		return false, nil
	case http.StatusUnauthorized:
		return true, nil
	default:
		return false, fmt.Errorf("unexpected answer %s", res.Status)
	}
}
