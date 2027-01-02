package auth

import (
	"crypto/sha256"
	"errors"
	"math"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"

	"nilswitt.dev/tmd-kit/internal/problem"
)

const (
	// failureWindow is how long rejected credentials count.
	failureWindow = time.Minute
	// acceptedFor is how long an accepted credential passes the limit: about
	// as long as an access token lives.
	acceptedFor = time.Hour
	// maxRemembered bounds the addresses and the accepted credentials kept.
	maxRemembered = 10_000
)

// FailureConfig configures a FailureLimiter, with the variable name every
// service shares.
type FailureConfig struct {
	// PerMinute is how many different credentials of one address may be
	// rejected in a minute; 0 turns the limit off.
	PerMinute int `env:"RATE_LIMIT_AUTH_FAILURES_PER_MINUTE" envDefault:"60"`
}

// Validate reports a configuration that makes no sense.
func (c FailureConfig) Validate() error {
	if c.PerMinute < 0 {
		return errors.New("RATE_LIMIT_AUTH_FAILURES_PER_MINUTE must not be negative")
	}

	return nil
}

// FailureLimiter limits how many credentials a client address can try. Many
// users may share an address, so it must not let one of them lock out the
// others: a credential counts once however often it is sent, as a client does
// with an expired token, and one that was accepted lately always passes.
//
// Limits are per instance. A nil *FailureLimiter limits nothing. It is safe
// for concurrent use.
type FailureLimiter struct {
	perMinute int
	addr      func(*http.Request) (netip.Addr, bool)
	now       func() time.Time

	mu       sync.Mutex
	failures map[netip.Addr]*failures
	accepted map[credential]time.Time
}

// credential is the hash of what a request authenticates with.
type credential [sha256.Size]byte

type failures struct {
	since    time.Time
	rejected map[credential]struct{}
}

// NewFailureLimiter returns a FailureLimiter. addr tells the address of a
// request's client, and false if it is unknown, which is not limited
// (proxyauth.Prefixes.ClientAddr).
func NewFailureLimiter(cfg FailureConfig, addr func(*http.Request) (netip.Addr, bool)) *FailureLimiter {
	return &FailureLimiter{
		perMinute: cfg.PerMinute, addr: addr, now: time.Now,
		failures: map[netip.Addr]*failures{}, accepted: map[credential]time.Time{},
	}
}

// Middleware is Wrap for an authentication that is the next handler.
func (l *FailureLimiter) Middleware() gin.HandlerFunc {
	return l.Wrap(func(c *gin.Context) { c.Next() })
}

// Wrap returns authenticate, which answers 429 instead to an address that
// tried too many credentials. It takes a 401 for a rejected credential and any
// other answer for an accepted one, so authenticate must refuse every bad
// credential: on a route that also serves without one, a made-up credential
// would count as accepted.
func (l *FailureLimiter) Wrap(authenticate gin.HandlerFunc) gin.HandlerFunc {
	return func(c *gin.Context) {
		// authenticate may replace the request.
		r := c.Request

		raw := requestCredential(r)
		if raw == "" {
			authenticate(c)
			return
		}

		if wait, ok := l.Allow(r, raw); !ok {
			c.Header("Retry-After", strconv.Itoa(int(math.Ceil(wait.Seconds()))))
			problem.Write(c, http.StatusTooManyRequests, "too many credentials were rejected, retry later")

			return
		}

		authenticate(c)

		switch status := c.Writer.Status(); {
		case status == http.StatusUnauthorized:
			l.Record(r, raw, false)
		case status == http.StatusTooManyRequests || status >= http.StatusInternalServerError:
			// Says nothing about the credential.
		default:
			l.Record(r, raw, true)
		}
	}
}

// Allow reports whether the client of r may try the credential raw, or else
// how long it must wait. Use it with Record where a credential arrives other
// than with the request, such as in a WebSocket message.
func (l *FailureLimiter) Allow(r *http.Request, raw string) (time.Duration, bool) {
	if l == nil || l.perMinute <= 0 {
		return 0, true
	}

	addr, ok := l.client(r)
	if !ok {
		return 0, true
	}

	now := l.now()

	l.mu.Lock()
	defer l.mu.Unlock()

	f := l.failures[addr]
	if f == nil || now.Sub(f.since) >= failureWindow || len(f.rejected) < l.perMinute {
		return 0, true
	}

	if at, ok := l.accepted[sha256.Sum256([]byte(raw))]; ok && now.Sub(at) < acceptedFor {
		return 0, true
	}

	return f.since.Add(failureWindow).Sub(now), false
}

// Record tells whether the credential raw that came with r was accepted.
func (l *FailureLimiter) Record(r *http.Request, raw string, accepted bool) {
	if l == nil || l.perMinute <= 0 {
		return
	}

	addr, ok := l.client(r)
	if !ok {
		return
	}

	now, id := l.now(), credential(sha256.Sum256([]byte(raw)))

	l.mu.Lock()
	defer l.mu.Unlock()

	if accepted {
		makeRoom(l.accepted, id, func(at time.Time) bool { return now.Sub(at) >= acceptedFor })
		l.accepted[id] = now

		return
	}

	f := l.failures[addr]
	if f == nil || now.Sub(f.since) >= failureWindow {
		makeRoom(l.failures, addr, func(f *failures) bool { return now.Sub(f.since) >= failureWindow })

		f = &failures{since: now, rejected: map[credential]struct{}{}}
		l.failures[addr] = f
	}

	// Bounds the memory an address takes: requests already under way pass
	// the limit.
	if len(f.rejected) < l.perMinute {
		f.rejected[id] = struct{}{}
	}
}

// client returns the address r counts for. An IPv6 user has a whole /64.
func (l *FailureLimiter) client(r *http.Request) (netip.Addr, bool) {
	addr, ok := l.addr(r)
	if !ok || !addr.Is6() {
		return addr, ok
	}

	prefix, err := addr.Prefix(64)

	return prefix.Addr(), err == nil
}

// makeRoom keeps m below maxRemembered before key is added: it drops the
// entries isOld reports, and failing that any one.
func makeRoom[K comparable, V any](m map[K]V, key K, isOld func(V) bool) {
	if _, ok := m[key]; ok || len(m) < maxRemembered {
		return
	}

	for k, v := range m {
		if isOld(v) {
			delete(m, k)
		}
	}

	for k := range m {
		if len(m) < maxRemembered {
			return
		}

		delete(m, k)
	}
}

// requestCredential returns everything r may authenticate with by itself: the
// Authorization header, ?token= and the subprotocols of a WebSocket handshake.
// All of them, as the services differ in which one wins: otherwise a constant
// value in one would hide the guesses in another.
func requestCredential(r *http.Request) string {
	return strings.Join(slices.Concat(
		r.Header.Values("Authorization"), r.URL.Query()["token"], r.Header.Values("Sec-WebSocket-Protocol"),
	), "\n")
}
