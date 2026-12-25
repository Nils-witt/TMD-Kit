package screentoken_test

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"nilswitt.dev/tmd-kit/offlinepass"
	"nilswitt.dev/tmd-kit/oidcauth"
	"nilswitt.dev/tmd-kit/screentoken"
)

var grant = screentoken.Grant{Screen: "screen-1", User: "sub-1", Maps: []string{"map-1", "map-2"}}

func newKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}

	return key
}

func issue(t *testing.T, key *rsa.PrivateKey) string {
	t.Helper()

	i, err := screentoken.NewIssuer(key)
	if err != nil {
		t.Fatal(err)
	}

	raw, expires, err := i.Issue(grant)
	if err != nil {
		t.Fatal(err)
	}

	if left := time.Until(expires); left < 9*time.Minute || left > 10*time.Minute {
		t.Errorf("token valid for %s, want 10m", left)
	}

	return raw
}

// api serves the public key of the key stored in it and counts the requests.
type api struct {
	url  string
	key  atomic.Pointer[rsa.PrivateKey]
	asks atomic.Int32
}

func newAPI(t *testing.T, key *rsa.PrivateKey) *api {
	t.Helper()

	a := &api{}
	a.key.Store(key)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a.asks.Add(1)

		current := a.key.Load()
		if current == nil {
			http.Error(w, "starting", http.StatusServiceUnavailable)
			return
		}

		h, err := screentoken.KeyHandler(current)
		if err != nil {
			t.Error(err)
			return
		}

		h.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)

	a.url = srv.URL + screentoken.KeyPath

	return a
}

func newVerifier(t *testing.T, url string, now func() time.Time) *screentoken.Verifier {
	t.Helper()

	v, err := screentoken.NewVerifier(screentoken.Options{KeyURL: url, Now: now})
	if err != nil {
		t.Fatal(err)
	}

	return v
}

func TestVerifier_AcceptsAToken(t *testing.T) {
	t.Parallel()

	key := newKey(t)
	a := newAPI(t, key)
	v := newVerifier(t, a.url, nil)

	for range 3 {
		got, err := v.Verify(t.Context(), issue(t, key))
		if err != nil || !reflect.DeepEqual(got, grant) {
			t.Fatalf("Verify = %+v, %v", got, err)
		}
	}

	if n := a.asks.Load(); n != 1 {
		t.Errorf("the key was fetched %d times, want once", n)
	}
}

func TestVerifier_RefusesAToken(t *testing.T) {
	t.Parallel()

	key := newKey(t)

	passes, err := offlinepass.NewIssuer(key, 0)
	if err != nil {
		t.Fatal(err)
	}

	pass, _, err := passes.Issue(&oidcauth.Principal{Issuer: "https://auth.example/", Subject: "sub-1"})
	if err != nil {
		t.Fatal(err)
	}

	later := func() time.Time { return time.Now().Add(screentoken.TTL + 2*time.Minute) }

	tests := []struct {
		name string
		raw  string
		now  func() time.Time
	}{
		{name: "signed with another key", raw: issue(t, newKey(t))},
		{name: "expired", raw: issue(t, key), now: later},
		{name: "offline pass of the same key", raw: pass},
		{name: "opaque", raw: "nonsense"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			v := newVerifier(t, newAPI(t, key).url, tt.now)
			if got, err := v.Verify(t.Context(), tt.raw); !errors.Is(err, screentoken.ErrInvalid) {
				t.Errorf("Verify = %+v, %v, want ErrInvalid", got, err)
			}
		})
	}
}

func TestVerifier_FollowsANewKey(t *testing.T) {
	t.Parallel()

	first, second := newKey(t), newKey(t)
	a := newAPI(t, first)
	now := time.Now()
	v := newVerifier(t, a.url, func() time.Time { return now })

	if _, err := v.Verify(t.Context(), issue(t, first)); err != nil {
		t.Fatal(err)
	}

	a.key.Store(second)

	// Forged tokens must not make the service flood the API.
	for range 5 {
		if _, err := v.Verify(t.Context(), issue(t, second)); !errors.Is(err, screentoken.ErrInvalid) {
			t.Fatalf("within the retry interval: %v", err)
		}
	}

	if n := a.asks.Load(); n != 1 {
		t.Errorf("the key was fetched %d times, want once", n)
	}

	now = now.Add(time.Minute)

	if _, err := v.Verify(t.Context(), issue(t, second)); err != nil {
		t.Errorf("with the new key: %v", err)
	}
}

func TestVerifier_MissingKeyIsNotARejection(t *testing.T) {
	t.Parallel()

	key := newKey(t)
	a := newAPI(t, nil)
	now := time.Now()
	v := newVerifier(t, a.url, func() time.Time { return now })

	if _, err := v.Verify(t.Context(), issue(t, key)); err == nil || errors.Is(err, screentoken.ErrInvalid) {
		t.Errorf("while the API starts: %v", err)
	}

	a.key.Store(key)

	now = now.Add(time.Minute)

	if _, err := v.Verify(t.Context(), issue(t, key)); err != nil {
		t.Errorf("once it runs: %v", err)
	}
}

func TestNewVerifier_RefusesARelativeURL(t *testing.T) {
	t.Parallel()

	for _, u := range []string{"", "/auth/screen-key", "file:///etc/passwd"} {
		if _, err := screentoken.NewVerifier(screentoken.Options{KeyURL: u}); err == nil {
			t.Errorf("accepted %q", u)
		}
	}
}

func TestIssuer_RequiresACompleteGrant(t *testing.T) {
	t.Parallel()

	i, err := screentoken.NewIssuer(newKey(t))
	if err != nil {
		t.Fatal(err)
	}

	for _, g := range []screentoken.Grant{
		{User: "u", Maps: []string{"m"}},
		{Screen: "s", Maps: []string{"m"}},
		{Screen: "s", User: "u"},
	} {
		if _, _, err := i.Issue(g); err == nil {
			t.Errorf("issued a token for %+v", g)
		}
	}
}

// The header and claim names are a contract between an API and tile servers
// of other versions.
func TestContract_TokenFormat(t *testing.T) {
	t.Parallel()

	parts := strings.Split(issue(t, newKey(t)), ".")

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

	if h := decode(parts[0]); h["typ"] != "tmd-screen+jwt" || h["alg"] != "RS256" {
		t.Errorf("header = %v", h)
	}

	c := decode(parts[1])
	for _, name := range []string{"iat", "exp"} {
		if _, ok := c[name].(float64); !ok {
			t.Errorf("claim %s = %v", name, c[name])
		}

		delete(c, name)
	}

	want := map[string]any{
		"iss": "tmd-screen", "aud": "tmd-tiles", "sub": "screen-1", "user": "sub-1", "maps": []any{"map-1", "map-2"},
	}
	if !reflect.DeepEqual(c, want) {
		t.Errorf("claims = %v, want %v", c, want)
	}
}
