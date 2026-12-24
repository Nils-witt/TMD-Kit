package proxyauth

import (
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
)

// Authenticator tells which requests come from a client whose certificate a
// trusted proxy verified. Its zero value accepts none.
type Authenticator struct {
	header  string
	trusted Prefixes
	// origins refuses the writes of other sites.
	origins *http.CrossOriginProtection
}

// New creates an Authenticator. It fails for a Config that Validate rejects.
//
// origins are the service's CORS origins ("scheme://host[:port]"): the only
// other sites whose requests may change something with a certificate. "*" is
// no such origin, since browsers never send certificates to it.
func New(cfg Config, origins []string) (Authenticator, error) {
	if err := cfg.Validate(); err != nil {
		return Authenticator{}, fmt.Errorf("proxyauth: %w", err)
	}

	if !cfg.Enabled() {
		return Authenticator{}, nil
	}

	protection := http.NewCrossOriginProtection()

	for _, origin := range origins {
		origin = strings.TrimSuffix(strings.TrimSpace(origin), "/")
		if origin == "" || origin == "*" {
			continue
		}

		if err := protection.AddTrustedOrigin(origin); err != nil {
			return Authenticator{}, fmt.Errorf("proxyauth: allowed origin: %w", err)
		}
	}

	return Authenticator{header: cfg.Header, trusted: slices.Clone(cfg.TrustedProxies), origins: protection}, nil
}

// CommonName returns the common name of the client certificate that
// authenticates r, and false if none does. The caller then authenticates r
// some other way.
//
// A request with an Authorization header is never authenticated by its
// certificate: the token may grant more, and a rejected one must not turn into
// another identity. A service that takes tokens from elsewhere, such as a
// query parameter, checks for those itself, before CommonName.
//
// Nor is a request other than GET, HEAD or OPTIONS that a browser sends for
// another site, unless the site is one of the origins given to New: the browser
// adds the certificate by itself, so any site could write in the user's name.
//
// Nor is a WebSocket handshake: a browser sends the certificate along by
// itself, and CORS doesn't cover WebSockets, so any site could open one in the
// user's name. See CommonNameForWebSocket.
func (a Authenticator) CommonName(r *http.Request) (string, bool) {
	if r.Header.Get("Upgrade") != "" {
		return "", false
	}

	return a.commonName(r)
}

// CommonNameForWebSocket is CommonName for an endpoint that serves WebSockets
// and checks the Origin header of every handshake itself. Any other endpoint
// must use CommonName.
func (a Authenticator) CommonNameForWebSocket(r *http.Request) (string, bool) {
	return a.commonName(r)
}

func (a Authenticator) commonName(r *http.Request) (string, bool) {
	if a.header == "" || r.Header.Get("Authorization") != "" {
		return "", false
	}

	values := r.Header.Values(a.header)
	if len(values) == 0 {
		return "", false
	}

	// Only the direct peer counts: X-Forwarded-For says nothing about who set
	// the header.
	if !a.trusted.Contains(peer(r.RemoteAddr)) {
		slog.WarnContext(r.Context(), "ignoring the client certificate header of an untrusted peer",
			"header", a.header, "peer", r.RemoteAddr)

		return "", false
	}

	// A proxy that appends its header instead of overwriting it passes on the
	// client's own value too, and nothing tells which is which.
	if len(values) > 1 {
		slog.WarnContext(r.Context(), "ignoring a repeated client certificate header: the proxy must overwrite it",
			"header", a.header, "peer", r.RemoteAddr)

		return "", false
	}

	name := strings.TrimSpace(values[0])
	if name == "" {
		return "", false
	}

	if err := a.origins.Check(r); err != nil {
		slog.WarnContext(r.Context(), "ignoring the client certificate of a write from another site",
			"origin", r.Header.Get("Origin"), "error", err)

		return "", false
	}

	return name, true
}

// peer is the address in a request's RemoteAddr, or the zero Addr, which is in
// no prefix.
func peer(remoteAddr string) netip.Addr {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}

	addr, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}
	}

	return addr
}
