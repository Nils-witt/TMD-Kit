package oidcauth_test

import (
	"errors"
	"testing"

	"nilswitt.dev/tmd-kit/logout"
	"nilswitt.dev/tmd-kit/oidcauth"
	"nilswitt.dev/tmd-kit/oidcauth/oidctest"
)

func TestVerifyLogoutToken(t *testing.T) {
	t.Parallel()
	p := oidctest.New(t, clientID)

	v, err := oidcauth.New(t.Context(), oidcauth.Options{Issuer: p.Issuer(), Audience: "api-audience", ClientID: clientID})
	if err != nil {
		t.Fatal(err)
	}

	got, err := v.VerifyLogoutToken(t.Context(), p.Token(t, p.LogoutClaims()))
	if err != nil {
		t.Fatalf("VerifyLogoutToken: %v", err)
	}

	if got.Subject != "user-123" || got.SID != "sid-1" || got.Issuer != p.Issuer() || got.IssuedAt.IsZero() ||
		got.ID != logout.ID(p.Issuer(), "jti-1") {
		t.Errorf("logout = %+v", got)
	}

	tests := []struct {
		name   string
		mutate func(map[string]any)
	}{
		{"access token audience", func(c map[string]any) { c["aud"] = "api-audience" }},
		{"no events", func(c map[string]any) { delete(c, "events") }},
		{"other event", func(c map[string]any) { c["events"] = map[string]any{"urn:other": map[string]any{}} }},
		{"event is no object", func(c map[string]any) {
			c["events"] = map[string]any{"http://schemas.openid.net/event/backchannel-logout": "yes"}
		}},
		{"nonce", func(c map[string]any) { c["nonce"] = "" }},
		{"no jti", func(c map[string]any) { delete(c, "jti") }},
		{"neither sub nor sid", func(c map[string]any) { delete(c, "sub"); delete(c, "sid") }},
		{"no iat", func(c map[string]any) { delete(c, "iat") }},
		{"expired", func(c map[string]any) { c["exp"] = 1 }},
		{"other issuer", func(c map[string]any) { c["iss"] = "https://evil.example/" }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			claims := p.LogoutClaims()
			tt.mutate(claims)

			if _, err := v.VerifyLogoutToken(t.Context(), p.Token(t, claims)); !errors.Is(err, logout.ErrInvalid) {
				t.Errorf("err = %v, want logout.ErrInvalid", err)
			}
		})
	}

	t.Run("sid only", func(t *testing.T) {
		t.Parallel()

		claims := p.LogoutClaims()
		delete(claims, "sub")

		got, err := v.VerifyLogoutToken(t.Context(), p.Token(t, claims))
		if err != nil || got.Subject != "" || got.SID != "sid-1" {
			t.Errorf("logout = %+v, %v", got, err)
		}
	})
}

func TestVerifySetsIssuedAtAndSID(t *testing.T) {
	t.Parallel()
	p := oidctest.New(t, clientID)
	claims := p.Claims()
	claims["sid"] = "sid-7"

	got, err := newVerifier(t, p).Verify(t.Context(), p.Token(t, claims))
	if err != nil {
		t.Fatal(err)
	}

	if got.SID != "sid-7" || got.IssuedAt.IsZero() {
		t.Errorf("principal sid %q, iat %v", got.SID, got.IssuedAt)
	}
}
