// Package oidctest provides a fake OpenID provider for the tests of the TMD
// services and the kit: it serves a discovery document and a JWKS, and signs
// access tokens and back-channel logout tokens.
package oidctest

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

// Provider is a fake OpenID provider backed by httptest.Server.
type Provider struct {
	Server   *httptest.Server
	Key      *rsa.PrivateKey
	KeyID    string
	ClientID string
}

// New starts a fake provider and registers cleanup on t.
func New(tb testing.TB, clientID string) *Provider {
	tb.Helper()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		tb.Fatalf("generating key: %v", err)
	}

	p := &Provider{Key: key, KeyID: "test-key", ClientID: clientID}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, map[string]any{
			"issuer":                                p.Issuer(),
			"authorization_endpoint":                p.Issuer() + "authorize/",
			"token_endpoint":                        p.Issuer() + "token/",
			"userinfo_endpoint":                     p.Issuer() + "userinfo/",
			"end_session_endpoint":                  p.Issuer() + "end-session/",
			"jwks_uri":                              p.Issuer() + "jwks/",
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("GET /jwks/", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{
			Key: &key.PublicKey, KeyID: p.KeyID, Algorithm: string(jose.RS256), Use: "sig",
		}}})
	})
	p.Server = httptest.NewServer(mux)
	tb.Cleanup(p.Server.Close)

	return p
}

// Issuer returns the issuer URL (with trailing slash, like Authentik).
func (p *Provider) Issuer() string {
	return p.Server.URL + "/"
}

// Claims returns a valid default claim set for an access token.
func (p *Provider) Claims() map[string]any {
	now := time.Now()

	return map[string]any{
		"iss":                p.Issuer(),
		"aud":                p.ClientID,
		"sub":                "user-123",
		"iat":                now.Unix(),
		"nbf":                now.Unix(),
		"exp":                now.Add(5 * time.Minute).Unix(),
		"preferred_username": "jdoe",
		"email":              "jdoe@example.com",
		"name":               "Jane Doe",
		"groups":             []string{"users", "admins"},
	}
}

// LogoutClaims returns a valid back-channel logout token claim set for
// user-123 in the provider session sid-1.
func (p *Provider) LogoutClaims() map[string]any {
	now := time.Now()

	return map[string]any{
		"iss":    p.Issuer(),
		"aud":    p.ClientID,
		"sub":    "user-123",
		"sid":    "sid-1",
		"iat":    now.Unix(),
		"exp":    now.Add(2 * time.Minute).Unix(),
		"jti":    "jti-1",
		"events": map[string]any{"http://schemas.openid.net/event/backchannel-logout": map[string]any{}},
	}
}

// Token signs claims with the provider's RSA key.
func (p *Provider) Token(tb testing.TB, claims map[string]any) string {
	tb.Helper()

	signer, err := jose.NewSigner(
		jose.SigningKey{Algorithm: jose.RS256, Key: p.Key},
		(&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", p.KeyID),
	)
	if err != nil {
		tb.Fatalf("creating signer: %v", err)
	}

	return sign(tb, signer, claims)
}

// TokenWith signs claims with an arbitrary key and algorithm (for negative tests).
func TokenWith(tb testing.TB, alg jose.SignatureAlgorithm, key any, claims map[string]any) string {
	tb.Helper()

	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: key}, (&jose.SignerOptions{}).WithType("JWT"))
	if err != nil {
		tb.Fatalf("creating signer: %v", err)
	}

	return sign(tb, signer, claims)
}

func sign(tb testing.TB, signer jose.Signer, claims map[string]any) string {
	tb.Helper()

	tok, err := jwt.Signed(signer).Claims(claims).Serialize()
	if err != nil {
		tb.Fatalf("signing token: %v", err)
	}

	return tok
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}
