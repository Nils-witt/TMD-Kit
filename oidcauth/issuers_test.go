package oidcauth_test

import (
	"errors"
	"testing"

	"nilswitt.dev/tmd-kit/oidcauth"
	"nilswitt.dev/tmd-kit/oidcauth/oidctest"
)

// TestVerify_Issuers covers the three kinds of issuer: the provider's and a
// trusted one for the audience only, a read-only one for any audience, and
// any other rejected, also when it borrows a known issuer's name.
func TestVerify_Issuers(t *testing.T) {
	t.Parallel()

	main, trusted, readOnly, unknown := oidctest.New(t, clientID), oidctest.New(t, clientID), oidctest.New(t, "other-app"), oidctest.New(t, clientID)

	v, err := oidcauth.New(t.Context(), oidcauth.Options{
		Issuer: main.Issuer(), Audience: clientID,
		TrustedIssuers: []string{trusted.Issuer()}, ReadOnlyIssuers: []string{readOnly.Issuer()},
	})
	if err != nil {
		t.Fatal(err)
	}

	withAud := func(p *oidctest.Provider, aud string) map[string]any {
		c := p.Claims()
		c["aud"] = aud

		return c
	}

	// A token claiming main's issuer, signed with another provider's key.
	forged := unknown.Token(t, main.Claims())

	tests := []struct {
		name         string
		token        string
		wantErr      bool
		wantReadOnly bool
	}{
		{name: "main", token: main.Token(t, main.Claims())},
		{name: "main, other audience", token: main.Token(t, withAud(main, "other-app")), wantErr: true},
		{name: "trusted", token: trusted.Token(t, trusted.Claims())},
		{name: "trusted, other audience", token: trusted.Token(t, withAud(trusted, "other-app")), wantErr: true},
		{name: "read-only, any audience", token: readOnly.Token(t, readOnly.Claims()), wantReadOnly: true},
		{name: "unknown issuer", token: unknown.Token(t, unknown.Claims()), wantErr: true},
		{name: "forged issuer", token: forged, wantErr: true},
		{name: "not a JWT", token: "tmd_api_api_secret", wantErr: true}, //nolint:gosec // G101: not a real token
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			p, err := v.Verify(t.Context(), tt.token)
			if tt.wantErr {
				if !errors.Is(err, oidcauth.ErrUnauthenticated) {
					t.Errorf("err = %v, want ErrUnauthenticated", err)
				}

				return
			}

			if err != nil {
				t.Fatal(err)
			}

			if p.ReadOnly != tt.wantReadOnly || p.Subject != "user-123" {
				t.Errorf("principal %+v, want ReadOnly %t", p, tt.wantReadOnly)
			}
		})
	}
}

func TestNew_RejectsDuplicateIssuers(t *testing.T) {
	t.Parallel()

	main, other := oidctest.New(t, clientID), oidctest.New(t, clientID)

	for name, opts := range map[string]oidcauth.Options{
		"main as read-only":       {ReadOnlyIssuers: []string{main.Issuer()}},
		"trusted and read-only":   {TrustedIssuers: []string{other.Issuer()}, ReadOnlyIssuers: []string{other.Issuer()}},
		"trusted twice":           {TrustedIssuers: []string{other.Issuer(), other.Issuer()}},
		"main as trusted, spaced": {TrustedIssuers: []string{" " + main.Issuer()}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			opts.Issuer, opts.Audience = main.Issuer(), clientID
			if _, err := oidcauth.New(t.Context(), opts); err == nil {
				t.Error("accepted")
			}
		})
	}
}

func TestConfig_Options(t *testing.T) {
	t.Parallel()

	const spa = "spa"

	c := oidcauth.Config{Issuer: "https://idp/", ClientID: spa}
	if o := c.Options(); o.Audience != spa || o.ClientID != spa {
		t.Errorf("Options() = %+v, want audience and client ID spa", o)
	}

	c.Audience = "api"
	if o := c.Options(); o.Audience != "api" || o.ClientID != spa {
		t.Errorf("Options() = %+v, want audience api, client ID spa", o)
	}
}

func TestLooksLikeJWT(t *testing.T) {
	t.Parallel()

	p := oidctest.New(t, clientID)

	for raw, want := range map[string]bool{
		p.Token(t, p.Claims()):  true,
		"tmd_api_api_abc":       false,
		"eyJhbGciOiJub25lIn0.x": false,
		"":                      false,
		"a.b.c":                 false,
	} {
		if got := oidcauth.LooksLikeJWT(raw); got != want {
			t.Errorf("LooksLikeJWT(%.20q) = %t, want %t", raw, got, want)
		}
	}
}

func TestPrincipal_InGroup(t *testing.T) {
	t.Parallel()

	p := oidcauth.Principal{Groups: []string{"admins", ""}}
	if !p.InGroup("admins") || p.InGroup("users") || p.InGroup("") {
		t.Error("InGroup is wrong")
	}
}
