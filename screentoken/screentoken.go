// Package screentoken lets a screen, a browser that shows a dashboard without
// a user signed in, load map overlays from the tile server.
//
// The API signs a token with its own key (serverkey) that names the user who
// sent the screen its map view and the maps of that view. The tile server
// accepts it with Verifier, knowing the API's public key from KeyHandler. A
// token grants nothing itself: the service must let it read only the maps it
// names, and of those only the ones the user may see now.
//
// Tokens cannot be called back, so they are short-lived (TTL) and a screen
// asks the API for the next one.
package screentoken

import (
	"crypto/rsa"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"nilswitt.dev/tmd-kit/serverkey"
)

const (
	// TTL is how long a token is valid.
	TTL = 10 * time.Minute

	// KeyPath is where the API serves its public key (KeyHandler).
	KeyPath = "/auth/screen-key"

	// TokenIssuer is the iss claim of every token, for a service that picks
	// the verifier of a token by it. It and tokenType tell the token apart
	// from every other JWT signed with a server key, such as offline passes.
	TokenIssuer = "tmd-screen"

	audience  = "tmd-tiles"
	tokenType = "tmd-screen+jwt" //nolint:gosec // G101: a media type

	clockSkew = time.Minute
)

// ErrInvalid is returned for a token that is not accepted.
var ErrInvalid = errors.New("invalid screen token")

// Grant is what a token says.
type Grant struct {
	// Screen is the screen's ID.
	Screen string
	// User is the OIDC subject of the user who sent the map view.
	User string
	// Maps are the IDs of the maps the screen may load, as far as User may
	// see them.
	Maps []string
}

func (g Grant) complete() bool { return g.Screen != "" && g.User != "" && len(g.Maps) > 0 }

// claims is the wire format, pinned by TestContract_TokenFormat: the API and
// the tile server are updated at different times.
type claims struct {
	jwt.Claims

	User string   `json:"user"`
	Maps []string `json:"maps"`
}

// Issuer issues tokens.
type Issuer struct {
	signer jose.Signer
	now    func() time.Time
}

// NewIssuer returns an Issuer signing with key.
func NewIssuer(key *rsa.PrivateKey) (*Issuer, error) {
	if key == nil {
		return nil, errors.New("screentoken: a key is required")
	}

	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key}, (&jose.SignerOptions{}).WithType(tokenType))
	if err != nil {
		return nil, fmt.Errorf("screentoken: creating the signer: %w", err)
	}

	return &Issuer{signer: signer, now: time.Now}, nil
}

// Issue returns a token for g, which must be complete, and when it expires.
func (i *Issuer) Issue(g Grant) (raw string, expires time.Time, err error) {
	if !g.complete() {
		return "", time.Time{}, errors.New("screentoken: a screen, a user and maps are required")
	}

	now := i.now().Truncate(time.Second)
	expires = now.Add(TTL)

	raw, err = jwt.Signed(i.signer).Claims(claims{
		Issuer: TokenIssuer, Subject: g.Screen, Audience: jwt.Audience{audience},
		IssuedAt: jwt.NewNumericDate(now), Expiry: jwt.NewNumericDate(expires),
		User: g.User, Maps: slices.Clone(g.Maps),
	}).Serialize()
	if err != nil {
		return "", time.Time{}, fmt.Errorf("screentoken: signing: %w", err)
	}

	return raw, expires, nil
}

// KeyHandler serves the public key of key as PEM. It needs no sign-in: the
// key is public.
func KeyHandler(key *rsa.PrivateKey) (http.Handler, error) {
	public, err := serverkey.PublicKeyPEM(key)
	if err != nil {
		return nil, fmt.Errorf("screentoken: %w", err)
	}

	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/x-pem-file")
		w.Header().Set("Cache-Control", "no-cache")
		_, _ = w.Write([]byte(public))
	}), nil
}
