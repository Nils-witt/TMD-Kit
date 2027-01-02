package oidcauth_test

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"nilswitt.dev/tmd-kit/oidcauth"
	"nilswitt.dev/tmd-kit/oidcauth/oidctest"
)

const clientID = "spa-client"

func newVerifier(t *testing.T, p *oidctest.Provider) *oidcauth.Verifier {
	t.Helper()

	v, err := oidcauth.New(t.Context(), oidcauth.Options{Issuer: p.Issuer(), Audience: clientID})
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}

	return v
}

func TestVerify_ValidToken(t *testing.T) {
	t.Parallel()
	p := oidctest.New(t, clientID)
	v := newVerifier(t, p)

	got, err := v.Verify(t.Context(), p.Token(t, p.Claims()))
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}

	if got.Subject != "user-123" || got.Username != "jdoe" || got.Email != "jdoe@example.com" || got.Name != "Jane Doe" {
		t.Errorf("unexpected principal: %+v", got)
	}

	if !slices.Equal(got.Groups, []string{"users", "admins"}) {
		t.Errorf("groups = %v", got.Groups)
	}

	if got.ExpiresAt.IsZero() {
		t.Error("ExpiresAt not set")
	}

	if got.Claims["iss"] != p.Issuer() {
		t.Errorf("raw claims missing iss: %v", got.Claims)
	}
}

func TestVerify_Endpoints(t *testing.T) {
	t.Parallel()
	p := oidctest.New(t, clientID)

	ep := newVerifier(t, p).Endpoints()
	if ep.AuthorizationEndpoint != p.Issuer()+"authorize/" || ep.TokenEndpoint != p.Issuer()+"token/" ||
		ep.EndSessionEndpoint != p.Issuer()+"end-session/" {
		t.Errorf("unexpected endpoints: %+v", ep)
	}
}

func TestVerify_CustomGroupsClaim(t *testing.T) {
	t.Parallel()
	p := oidctest.New(t, clientID)

	v, err := oidcauth.New(t.Context(), oidcauth.Options{Issuer: p.Issuer(), Audience: clientID, GroupsClaim: "roles"})
	if err != nil {
		t.Fatal(err)
	}

	claims := p.Claims()
	claims["roles"] = "editor viewer"

	got, err := v.Verify(t.Context(), p.Token(t, claims))
	if err != nil {
		t.Fatal(err)
	}

	if !slices.Equal(got.Groups, []string{"editor", "viewer"}) {
		t.Errorf("groups = %v", got.Groups)
	}
}

func TestVerify_Rejects(t *testing.T) {
	t.Parallel()
	p := oidctest.New(t, clientID)
	v := newVerifier(t, p)

	otherKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}

	tests := map[string]func() string{
		"wrong audience": func() string {
			c := p.Claims()
			c["aud"] = "other-client"

			return p.Token(t, c)
		},
		"wrong issuer": func() string {
			c := p.Claims()
			c["iss"] = "https://evil.example.com/"

			return p.Token(t, c)
		},
		"expired": func() string {
			c := p.Claims()
			c["exp"] = time.Now().Add(-time.Minute).Unix()

			return p.Token(t, c)
		},
		"not yet valid": func() string {
			c := p.Claims()
			c["nbf"] = time.Now().Add(10 * time.Minute).Unix()
			c["exp"] = time.Now().Add(20 * time.Minute).Unix()

			return p.Token(t, c)
		},
		"unknown signing key": func() string {
			return oidctest.TokenWith(t, jose.RS256, otherKey, p.Claims())
		},
		"HS256": func() string {
			return oidctest.TokenWith(t, jose.HS256, []byte("0123456789abcdef0123456789abcdef"), p.Claims())
		},
		"alg none": func() string {
			parts := strings.Split(p.Token(t, p.Claims()), ".")
			header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`))

			return header + "." + parts[1] + "."
		},
		"id token": func() string {
			c := p.Claims()
			delete(c, "azp")
			delete(c, "scope")

			return p.Token(t, c)
		},
		"no scope": func() string {
			c := p.Claims()
			delete(c, "scope")

			return p.Token(t, c)
		},
		"no client": func() string {
			c := p.Claims()
			delete(c, "azp")

			return p.Token(t, c)
		},
		"no issue time": func() string {
			c := p.Claims()
			delete(c, "iat")

			return p.Token(t, c)
		},
		"issued in the future": func() string {
			c := p.Claims()
			c["iat"] = time.Now().Add(3 * time.Minute).Unix()

			return p.Token(t, c)
		},
		"too long-lived": func() string {
			c := p.Claims()
			c["exp"] = time.Now().Add(25 * time.Hour).Unix()

			return p.Token(t, c)
		},
		"garbage": func() string { return "not-a-jwt" },
	}

	for name, mk := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			_, err := v.Verify(t.Context(), mk())
			if !errors.Is(err, oidcauth.ErrUnauthenticated) {
				t.Fatalf("expected ErrUnauthenticated, got %v", err)
			}
		})
	}
}

func TestVerify_ClientIDClaim(t *testing.T) {
	t.Parallel()
	p := oidctest.New(t, clientID)

	// As RFC 9068 names the client.
	claims := p.Claims()
	claims["client_id"] = claims["azp"]
	delete(claims, "azp")

	if _, err := newVerifier(t, p).Verify(t.Context(), p.Token(t, claims)); err != nil {
		t.Error(err)
	}
}

func TestVerify_AuthTime(t *testing.T) {
	t.Parallel()
	p := oidctest.New(t, clientID)
	v := newVerifier(t, p)

	claims := p.Claims()
	claims["auth_time"] = 1_700_000_000

	got, err := v.Verify(t.Context(), p.Token(t, claims))
	if err != nil || got.AuthTime.Unix() != 1_700_000_000 {
		t.Errorf("AuthTime = %s, %v", got.AuthTime, err)
	}

	delete(claims, "auth_time")

	if got, err = v.Verify(t.Context(), p.Token(t, claims)); err != nil || !got.AuthTime.IsZero() {
		t.Errorf("without the claim: %s, %v", got.AuthTime, err)
	}
}

// A provider that leaves a claim out refuses everyone, so the log says why,
// but not with every request.
func TestVerify_LogsARefusedProviderTokenOnce(t *testing.T) {
	t.Parallel()
	p := oidctest.New(t, clientID)

	var buf bytes.Buffer

	v, err := oidcauth.New(t.Context(), oidcauth.Options{
		Issuer: p.Issuer(), Audience: clientID, Log: slog.New(slog.NewTextHandler(&buf, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}

	claims := p.Claims()
	delete(claims, "scope")

	for range 3 {
		if _, err := v.Verify(t.Context(), p.Token(t, claims)); err == nil {
			t.Fatal("accepted")
		}
	}

	if n := strings.Count(buf.String(), "scope or azp"); n != 1 {
		t.Errorf("logged %d times: %s", n, buf.String())
	}
}

func TestVerify_ForgedTokensDoNotReachTheProvider(t *testing.T) {
	t.Parallel()

	p, forger := oidctest.New(t, clientID), oidctest.New(t, clientID)
	now := time.Now()

	v, err := oidcauth.New(t.Context(), oidcauth.Options{
		Issuer: p.Issuer(), Audience: clientID, Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	for range 20 {
		if _, err := v.Verify(t.Context(), forger.Token(t, p.Claims())); err == nil {
			t.Fatal("a forged token was accepted")
		}
	}

	if n := p.KeyFetches(); n != 1 {
		t.Errorf("20 forged tokens fetched the keys %d times, want once", n)
	}

	// The provider changes its key: accepted after the interval.
	p.Key = forger.Key

	now = now.Add(31 * time.Second)

	if _, err := v.Verify(t.Context(), p.Token(t, p.Claims())); err != nil {
		t.Errorf("a token signed with the new key: %v", err)
	}
}

func TestNewVerifier_Errors(t *testing.T) {
	t.Parallel()

	if _, err := oidcauth.New(t.Context(), oidcauth.Options{Issuer: "http://127.0.0.1:1/", Audience: clientID}); err == nil {
		t.Error("expected discovery error")
	}

	p := oidctest.New(t, clientID)
	if _, err := oidcauth.New(t.Context(), oidcauth.Options{Issuer: p.Issuer()}); err == nil {
		t.Error("expected error for empty audience")
	}
}
