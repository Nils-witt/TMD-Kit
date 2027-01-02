package auth_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"nilswitt.dev/tmd-kit/auth"
	"nilswitt.dev/tmd-kit/proxyauth"
)

const (
	goodToken = "good"
	clientA   = "203.0.113.1:80"
	clientB   = "203.0.113.2:80"
)

// limited serves a route accepting goodToken behind a limiter of three
// rejected credentials, on the clock now.
func limited(perMinute int, now *time.Time) func(peer, token string) *httptest.ResponseRecorder {
	gin.SetMode(gin.TestMode)

	l := auth.NewFailureLimiter(auth.FailureConfig{PerMinute: perMinute}, proxyauth.Prefixes{}.ClientAddr)
	l.SetNow(func() time.Time { return *now })

	r := gin.New()
	r.GET("/", l.Middleware(), func(c *gin.Context) {
		if c.GetHeader("Authorization") != "Bearer "+goodToken {
			c.AbortWithStatus(http.StatusUnauthorized)
			return
		}

		c.Status(http.StatusNoContent)
	})

	return func(peer, token string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/", http.NoBody) //nolint:noctx // the handler uses no context
		req.RemoteAddr = peer

		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}

		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)

		return w
	}
}

func TestFailureLimiter(t *testing.T) {
	t.Parallel()

	now := time.Now()
	get := limited(3, &now)

	want := func(step, peer, token string, status int) {
		t.Helper()

		if w := get(peer, token); w.Code != status {
			t.Errorf("%s: %d, want %d", step, w.Code, status)
		}
	}

	want("accepted", clientA, goodToken, http.StatusNoContent)

	for range 10 {
		want("the same expired token again", clientA, "expired", http.StatusUnauthorized)
		want("no credential", clientA, "", http.StatusUnauthorized)
	}

	want("second", clientA, "guess-1", http.StatusUnauthorized)
	want("third", clientA, "guess-2", http.StatusUnauthorized)

	if w := get(clientA, "guess-3"); w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") != "60" {
		t.Errorf("fourth: %d, Retry-After %q", w.Code, w.Header().Get("Retry-After"))
	}

	want("a user at the same address", clientA, goodToken, http.StatusNoContent)
	want("another address", clientB, "guess-3", http.StatusUnauthorized)

	now = now.Add(time.Minute)

	want("a minute later", clientA, "guess-3", http.StatusUnauthorized)
}

// Whichever of them a service reads, guesses there are counted.
func TestFailureLimiter_CredentialPlaces(t *testing.T) {
	t.Parallel()

	places := map[string]func(r *http.Request, token string){
		"header":      func(r *http.Request, token string) { r.Header.Set("Authorization", "Bearer "+token) },
		"query":       func(r *http.Request, token string) { r.URL.RawQuery = "token=" + token },
		"subprotocol": func(r *http.Request, token string) { r.Header.Set("Sec-WebSocket-Protocol", "bearer, "+token) },
		"query behind a constant header": func(r *http.Request, token string) {
			r.Header.Set("Authorization", "Basic x")
			r.URL.RawQuery = "token=" + token
		},
	}
	for name, set := range places {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			l := auth.NewFailureLimiter(auth.FailureConfig{PerMinute: 1}, proxyauth.Prefixes{}.ClientAddr)
			r := gin.New()
			r.GET("/", l.Wrap(func(c *gin.Context) { c.AbortWithStatus(http.StatusUnauthorized) }))

			for i, want := range []int{http.StatusUnauthorized, http.StatusTooManyRequests} {
				req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", http.NoBody)
				set(req, fmt.Sprint("guess-", i))

				w := httptest.NewRecorder()
				r.ServeHTTP(w, req)

				if w.Code != want {
					t.Errorf("guess %d: %d, want %d", i, w.Code, want)
				}
			}
		})
	}
}

func TestFailureLimiter_Off(t *testing.T) {
	t.Parallel()

	now := time.Now()
	get := limited(0, &now)

	for i := range 100 {
		if w := get(clientA, fmt.Sprint("guess-", i)); w.Code != http.StatusUnauthorized {
			t.Fatalf("request %d: %d", i, w.Code)
		}
	}

	var none *auth.FailureLimiter

	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", http.NoBody)
	none.Record(r, "x", false)

	if _, ok := none.Allow(r, "x"); !ok {
		t.Error("a nil limiter refused a credential")
	}
}

func TestFailureLimiter_Addresses(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		first, next string
		known       bool
		limited     bool
	}{
		{name: "the same ipv6 network", first: "2001:db8::1", next: "2001:db8::2", known: true, limited: true},
		{name: "another ipv6 network", first: "2001:db8::1", next: "2001:db8:0:1::1", known: true},
		{name: "another ipv4 address", first: "203.0.113.1", next: "203.0.113.2", known: true},
		{name: "unknown", first: "203.0.113.1", next: "203.0.113.1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			l := auth.NewFailureLimiter(auth.FailureConfig{PerMinute: 1}, func(r *http.Request) (netip.Addr, bool) {
				return netip.MustParseAddr(r.RemoteAddr), tt.known
			})

			r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", http.NoBody)
			r.RemoteAddr = tt.first
			l.Record(r, "a", false)

			r.RemoteAddr = tt.next
			if _, ok := l.Allow(r, "b"); ok == tt.limited {
				t.Errorf("Allow = %t, want %t", ok, !tt.limited)
			}
		})
	}
}
