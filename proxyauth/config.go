// Package proxyauth reads the client certificate that a reverse proxy
// terminating mTLS verified: the proxy names the client in a header, by the
// certificate's common name (the CN alone, not the subject DN).
//
// Every service decides the same way whether a request is such a client's
// (Authenticator). Whom the name belongs to and what they may do is up to the
// service, whose accounts it knows.
package proxyauth

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"unicode"
)

// Match is the field of an account the common name is compared with.
type Match string

// The fields.
const (
	MatchUsername Match = "username"
	MatchEmail    Match = "email"
)

// Config is the part of a service's configuration, with the variable names
// every service shares. Embed it in the service's caarlos0/env Config struct
// and call Validate.
type Config struct {
	// Header carries the common name, e.g. X-SSL-Client-CN. Empty turns
	// client certificates off.
	Header string `env:"PROXY_AUTH_HEADER"`
	// Match is what the service compares the common name with, ignoring case.
	// A service without accounts has nothing to compare.
	Match Match `env:"PROXY_AUTH_MATCH" envDefault:"username"`
	// TrustedProxies are the peers Header is accepted from. Each must
	// overwrite or clear a value the client sent.
	TrustedProxies Prefixes `env:"TRUSTED_PROXIES"`
}

// Enabled reports whether client certificates are accepted.
func (c *Config) Enabled() bool { return c.Header != "" }

// Validate normalizes the values and rejects a configuration that would
// accept the header from nobody, or compare it with an unknown field.
func (c *Config) Validate() error {
	c.Header = strings.TrimSpace(c.Header)
	c.Match = Match(strings.ToLower(strings.TrimSpace(string(c.Match))))

	switch c.Match {
	case MatchUsername, MatchEmail:
	case "":
		c.Match = MatchUsername
	default:
		return fmt.Errorf("PROXY_AUTH_MATCH %q must be %s or %s", c.Match, MatchUsername, MatchEmail)
	}

	if c.Enabled() && len(c.TrustedProxies) == 0 {
		return errors.New("PROXY_AUTH_HEADER requires TRUSTED_PROXIES: the header is only accepted from trusted proxies")
	}

	return nil
}

// Prefixes is a list of IP addresses and CIDR subnets, separated by commas or
// white space. A bare address is a single-host subnet.
type Prefixes []netip.Prefix

// UnmarshalText implements encoding.TextUnmarshaler.
func (p *Prefixes) UnmarshalText(text []byte) error {
	items := strings.FieldsFunc(string(text), func(r rune) bool { return r == ',' || unicode.IsSpace(r) })
	prefixes := make(Prefixes, 0, len(items))

	for _, item := range items {
		prefix, err := parsePrefix(item)
		if err != nil {
			return err
		}

		prefixes = append(prefixes, prefix)
	}

	*p = prefixes

	return nil
}

// Strings returns the prefixes in CIDR notation, as gin's SetTrustedProxies
// takes them.
func (p Prefixes) Strings() []string {
	out := make([]string, 0, len(p))
	for _, prefix := range p {
		out = append(out, prefix.String())
	}

	return out
}

// Contains reports whether addr is in one of the prefixes. An empty list
// contains nothing.
func (p Prefixes) Contains(addr netip.Addr) bool {
	addr = addr.Unmap()

	for _, prefix := range p {
		if prefix.Contains(addr) {
			return true
		}
	}

	return false
}

func parsePrefix(s string) (netip.Prefix, error) {
	if !strings.Contains(s, "/") {
		addr, err := netip.ParseAddr(s)
		if err != nil {
			return netip.Prefix{}, fmt.Errorf("%q is neither an IP address nor a CIDR", s)
		}

		addr = addr.Unmap()

		return netip.PrefixFrom(addr, addr.BitLen()), nil
	}

	prefix, err := netip.ParsePrefix(s)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("%q is neither an IP address nor a CIDR", s)
	}

	return prefix.Masked(), nil
}
