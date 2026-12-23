package instance

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"nilswitt.dev/tmd-kit/offlinepass"
	"nilswitt.dev/tmd-kit/oidcauth"
	"nilswitt.dev/tmd-kit/serverkey"
)

const accessToken = "access-token"

type fakeOIDC struct{}

func (fakeOIDC) Verify(_ context.Context, raw string) (oidcauth.Principal, error) {
	if raw != accessToken {
		return oidcauth.Principal{}, oidcauth.ErrUnauthenticated
	}

	return oidcauth.Principal{Subject: "online"}, nil
}

func issuePass(t *testing.T) (pass, public string) {
	t.Helper()

	key, err := serverkey.EnsureLoadPrivateKey(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	issuer, err := offlinepass.NewIssuer(key, 0)
	if err != nil {
		t.Fatal(err)
	}

	pass, _, err = issuer.Issue(&oidcauth.Principal{Issuer: "https://idp.example", Subject: "s1", Username: "anna"})
	if err != nil {
		t.Fatal(err)
	}

	raw, err := serverkey.PublicKeyPEM(key)
	if err != nil {
		t.Fatal(err)
	}

	public = filepath.Join(t.TempDir(), "cloud.pem")
	if err := os.WriteFile(public, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}

	return pass, public
}

func TestTokenVerifier(t *testing.T) {
	t.Parallel()

	pass, public := issuePass(t)
	foreign, _ := issuePass(t)

	var answer, asked atomic.Int64

	answer.Store(http.StatusOK)

	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked.Add(1)

		if r.URL.Path != mePath || r.Header.Get("Authorization") != "Bearer "+pass {
			t.Errorf("asked %s with %q", r.URL, r.Header.Get("Authorization"))
		}

		w.WriteHeader(int(answer.Load()))
	}))
	t.Cleanup(api.Close)

	v, err := NewTokenVerifier(&Config{APIURL: api.URL, CloudPublicKeyFile: public}, fakeOIDC{})
	if err != nil {
		t.Fatal(err)
	}

	now := time.Now()
	v.now = func() time.Time { return now }

	if p, err := v.Verify(t.Context(), accessToken); err != nil || p.Subject != "online" || p.ReadOnly {
		t.Errorf("an access token: %+v, %v", p, err)
	}

	// The API must not see a token that is not the cloud's pass.
	for _, raw := range []string{foreign, "x"} {
		if _, err := v.Verify(t.Context(), raw); !errors.Is(err, oidcauth.ErrUnauthenticated) {
			t.Errorf("a token of someone else: %v", err)
		}
	}

	check := func(what string, wantAsked int64, want error) {
		t.Helper()

		p, err := v.Verify(t.Context(), pass)
		if want == nil && (err != nil || p.Username != "anna" || !p.ReadOnly) || want != nil && !errors.Is(err, want) {
			t.Errorf("%s: %+v, %v", what, p, err)
		}

		if asked.Load() != wantAsked {
			t.Errorf("%s: asked the api %d times, want %d", what, asked.Load(), wantAsked)
		}
	}

	check("first", 1, nil)
	check("again", 1, nil)

	answer.Store(http.StatusBadGateway)

	now = now.Add(passFresh)

	check("api restarting", 2, nil)

	now = now.Add(passStale)

	if _, err := v.Verify(t.Context(), pass); err == nil || errors.Is(err, oidcauth.ErrUnauthenticated) {
		t.Errorf("api away for long: %v", err)
	}

	answer.Store(http.StatusUnauthorized)
	check("user disabled", 4, oidcauth.ErrUnauthenticated)
	check("still disabled", 4, oidcauth.ErrUnauthenticated)
}
