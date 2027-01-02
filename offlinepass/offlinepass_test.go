package offlinepass_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"nilswitt.dev/tmd-kit/offlinepass"
	"nilswitt.dev/tmd-kit/oidcauth"
	"nilswitt.dev/tmd-kit/oidcauth/oidctest"
	"nilswitt.dev/tmd-kit/serverkey"
)

// The issuer and subject of the access tokens the passes are for.
const (
	providerIssuer = "https://auth.example/"
	userSubject    = "sub-1"
)

func newKey(t *testing.T) (key *rsa.PrivateKey, publicPEM string) {
	t.Helper()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}

	publicPEM, err = serverkey.PublicKeyPEM(key)
	if err != nil {
		t.Fatal(err)
	}

	return key, publicPEM
}

func allow(context.Context, *oidcauth.Principal) (bool, error) { return false, nil }

func issue(t *testing.T, key *rsa.PrivateKey) string {
	t.Helper()

	i, err := offlinepass.NewIssuer(key, 0)
	if err != nil {
		t.Fatal(err)
	}

	raw, expires, err := i.Issue(&oidcauth.Principal{
		Issuer: providerIssuer, Subject: userSubject, Username: "jdoe", Groups: []string{"crew"}, SID: "sid-1",
	})
	if err != nil {
		t.Fatal(err)
	}

	if left := time.Until(expires); left < 23*time.Hour || left > 24*time.Hour {
		t.Errorf("pass valid for %s, want 24h", left)
	}

	return raw
}

func newVerifier(t *testing.T, opts offlinepass.Options) *offlinepass.Verifier {
	t.Helper()

	if opts.Refuse == nil {
		opts.Refuse = allow
	}

	v, err := offlinepass.NewVerifier(opts)
	if err != nil {
		t.Fatal(err)
	}

	return v
}

func TestVerifier_AcceptsAPass(t *testing.T) {
	t.Parallel()

	key, pub := newKey(t)

	p, err := newVerifier(t, offlinepass.Options{PublicKeyPEM: pub}).Verify(t.Context(), issue(t, key))
	if err != nil {
		t.Fatal(err)
	}

	same := p.Issuer == providerIssuer && p.Subject == userSubject && p.Username == "jdoe" && p.SID == "sid-1"
	if !same || !slices.Equal(p.Groups, []string{"crew"}) || !p.ReadOnly || p.IssuedAt.IsZero() || p.ExpiresAt.IsZero() {
		t.Errorf("principal = %+v", p)
	}
}

// A pass issued after the logout, for an access token issued before it, must
// count as issued before it.
func TestVerifier_IssuedAtIsTheAccessTokens(t *testing.T) {
	t.Parallel()

	key, pub := newKey(t)

	i, err := offlinepass.NewIssuer(key, 0)
	if err != nil {
		t.Fatal(err)
	}

	issuedAt := time.Now().Add(-time.Hour).Truncate(time.Second)

	raw, _, err := i.Issue(&oidcauth.Principal{Subject: userSubject, IssuedAt: issuedAt})
	if err != nil {
		t.Fatal(err)
	}

	p, err := newVerifier(t, offlinepass.Options{PublicKeyPEM: pub}).Verify(t.Context(), raw)
	if err != nil || !p.IssuedAt.Equal(issuedAt) {
		t.Errorf("IssuedAt = %s, %v, want %s", p.IssuedAt, err, issuedAt)
	}

	// The pass of a cloud that does not send the claim has its own time.
	p, err = newVerifier(t, offlinepass.Options{PublicKeyPEM: pub}).Verify(t.Context(), issue(t, key))
	if err != nil || time.Since(p.IssuedAt) > time.Minute {
		t.Errorf("IssuedAt = %s, %v, want now", p.IssuedAt, err)
	}
}

func TestVerifier_RefusesAPass(t *testing.T) {
	t.Parallel()

	key, pub := newKey(t)
	other, _ := newKey(t)

	tests := []struct {
		name string
		raw  string
		opts offlinepass.Options
	}{
		{name: "signed with another key", raw: issue(t, other)},
		{name: "expired", raw: issue(t, key), opts: offlinepass.Options{
			Now: func() time.Time { return time.Now().Add(24*time.Hour + 2*time.Minute) },
		}},
		{name: "of a disabled user", raw: issue(t, key), opts: offlinepass.Options{
			Refuse: func(_ context.Context, p *oidcauth.Principal) (bool, error) { return p.Subject == userSubject, nil },
		}},
		{name: "opaque", raw: "nonsense"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			tt.opts.PublicKeyPEM = pub
			if _, err := newVerifier(t, tt.opts).Verify(t.Context(), tt.raw); !errors.Is(err, oidcauth.ErrUnauthenticated) {
				t.Errorf("error = %v, want ErrUnauthenticated", err)
			}
		})
	}
}

func TestVerifier_FailedUserCheckIsNotARejection(t *testing.T) {
	t.Parallel()

	key, pub := newKey(t)
	down := errors.New("database down")
	v := newVerifier(t, offlinepass.Options{
		PublicKeyPEM: pub, Refuse: func(context.Context, *oidcauth.Principal) (bool, error) { return false, down },
	})

	_, err := v.Verify(t.Context(), issue(t, key))
	if !errors.Is(err, down) || errors.Is(err, oidcauth.ErrUnauthenticated) {
		t.Errorf("error = %v", err)
	}
}

func TestVerifier_PassesAccessTokensOn(t *testing.T) {
	t.Parallel()

	provider := oidctest.New(t, "spa")

	inner, err := oidcauth.New(t.Context(), oidcauth.Options{Issuer: provider.Issuer(), Audience: "spa"})
	if err != nil {
		t.Fatal(err)
	}

	key, pub := newKey(t)

	p, err := newVerifier(t, offlinepass.Options{PublicKeyPEM: pub, OIDC: inner}).Verify(t.Context(), provider.Token(t, provider.Claims()))
	if err != nil || p.ReadOnly {
		t.Errorf("access token = %+v, %v", p, err)
	}

	// The cloud's own verifier must not take a pass.
	if _, err := inner.Verify(t.Context(), issue(t, key)); !errors.Is(err, oidcauth.ErrUnauthenticated) {
		t.Errorf("oidcauth on a pass: %v", err)
	}
}

func TestNewVerifier_RequiresRefuse(t *testing.T) {
	t.Parallel()

	_, pub := newKey(t)
	if _, err := offlinepass.NewVerifier(offlinepass.Options{PublicKeyPEM: pub}); err == nil {
		t.Error("a Verifier that can lock nobody out was created")
	}
}

// The header and claim names are a contract between a cloud and caches of
// other versions.
func TestContract_PassFormat(t *testing.T) {
	t.Parallel()

	key, _ := newKey(t)

	i, err := offlinepass.NewIssuer(key, 0)
	if err != nil {
		t.Fatal(err)
	}

	raw, _, err := i.Issue(&oidcauth.Principal{
		Issuer: providerIssuer, Subject: userSubject, Username: "jdoe", Groups: []string{"crew"}, SID: "sid-1",
		IssuedAt: time.Unix(1_700_000_000, 0),
	})
	if err != nil {
		t.Fatal(err)
	}

	parts := strings.Split(raw, ".")

	decode := func(part string) map[string]any {
		b, err := base64.RawURLEncoding.DecodeString(part)
		if err != nil {
			t.Fatal(err)
		}

		m := map[string]any{}
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatal(err)
		}

		return m
	}

	if h := decode(parts[0]); h["typ"] != "tmd-offline-pass+jwt" || h["alg"] != "RS256" {
		t.Errorf("header = %v", h)
	}

	c := decode(parts[1])
	if c["iss"] != "tmd-offline-pass" || c["aud"] != "tmd-cache" || c["oidc_iss"] != providerIssuer || c["oidc_iat"] != float64(1_700_000_000) {
		t.Errorf("claims = %v", c)
	}

	for _, name := range []string{"jti", "sub", "sid", "iat", "exp", "preferred_username", "groups"} {
		if _, ok := c[name]; !ok {
			t.Errorf("claim %s is missing", name)
		}
	}
}
