package proxyauth

import (
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
)

// forwardedHeaders are those a proxy names its client in.
var forwardedHeaders = []string{"X-Forwarded-For", "X-Real-IP", "Forwarded"}

// ClientAddr returns the address of the client that sent r: the peer's, or
// behind the proxies p the one they forwarded (the last entry of
// X-Forwarded-For that is none of them, or else X-Real-IP).
//
// It reports false when the address is unknown. That includes a peer outside
// p that forwards an address: probably a proxy missing in TRUSTED_PROXIES,
// whose clients would all seem to be one. So use it for limits that may be
// left out, not to decide on access.
func (p Prefixes) ClientAddr(r *http.Request) (netip.Addr, bool) {
	peer, ok := parseAddr(r.RemoteAddr)
	if !ok {
		return netip.Addr{}, false
	}

	if !p.Contains(peer) {
		forwards := slices.ContainsFunc(forwardedHeaders, func(name string) bool { return r.Header.Get(name) != "" })
		return peer, !forwards
	}

	forwarded := r.Header.Values("X-Forwarded-For")
	if len(forwarded) == 0 {
		return parseAddr(r.Header.Get("X-Real-IP"))
	}

	for _, hop := range slices.Backward(strings.Split(strings.Join(forwarded, ","), ",")) {
		addr, ok := parseAddr(hop)
		if !ok {
			return netip.Addr{}, false
		}

		if !p.Contains(addr) {
			return addr, true
		}
	}

	return netip.Addr{}, false
}

// parseAddr parses an IP address with or without a port.
func parseAddr(s string) (netip.Addr, bool) {
	s = strings.TrimSpace(s)
	if host, _, err := net.SplitHostPort(s); err == nil {
		s = host
	}

	addr, err := netip.ParseAddr(strings.Trim(s, "[]"))
	if err != nil {
		return netip.Addr{}, false
	}

	return addr.Unmap().WithZone(""), true
}
