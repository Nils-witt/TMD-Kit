package proxyauth_test

import (
	"cmp"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"nilswitt.dev/tmd-kit/proxyauth"
)

const (
	header = "X-SSL-Client-CN"
	proxy  = "10.0.0.1:1234"
	alice  = "alice"
	spa    = "https://spa.example.com"

	headerOrigin    = "Origin"
	headerFetchSite = "Sec-Fetch-Site"
)

func prefixes(t *testing.T, s string) proxyauth.Prefixes {
	t.Helper()

	var p proxyauth.Prefixes
	if err := p.UnmarshalText([]byte(s)); err != nil {
		t.Fatal(err)
	}

	return p
}

func TestAuthenticator_CommonName(t *testing.T) {
	t.Parallel()

	auth, err := proxyauth.New(proxyauth.Config{Header: header, TrustedProxies: prefixes(t, "10.0.0.0/8, ::1")},
		[]string{"*", spa + "/"})
	if err != nil {
		t.Fatal(err)
	}

	upgrade := http.Header{"Connection": {"Upgrade"}, "Upgrade": {"websocket"}}

	tests := []struct {
		name          string
		off           bool
		method        string
		peer          string
		cn            []string
		headers       http.Header
		want          string
		wantWebSocket string
	}{
		{name: "trusted proxy", cn: []string{alice}, want: alice, wantWebSocket: alice},
		{name: "trusted ipv6 proxy", peer: "[::1]:80", cn: []string{alice}, want: alice, wantWebSocket: alice},
		{name: "ipv4-mapped proxy", peer: "[::ffff:10.0.0.1]:80", cn: []string{alice}, want: alice, wantWebSocket: alice},
		{name: "white space", cn: []string{" alice "}, want: alice, wantWebSocket: alice},
		{name: "a dn isn't parsed", cn: []string{"CN=alice,O=Example"}, want: "CN=alice,O=Example", wantWebSocket: "CN=alice,O=Example"},
		{name: "no header"},
		{name: "blank", cn: []string{"  "}},
		{name: "turned off", off: true, cn: []string{alice}},
		{name: "untrusted peer", peer: "192.0.2.1:80", cn: []string{alice}},
		{name: "unparsable peer", peer: "@", cn: []string{alice}},
		{
			name: "untrusted peer naming the proxy", peer: "192.0.2.1:80", cn: []string{alice},
			headers: http.Header{"X-Forwarded-For": {"10.0.0.1"}},
		},
		{name: "repeated header", cn: []string{"mallory", alice}},
		{name: "bearer token wins", cn: []string{alice}, headers: http.Header{"Authorization": {"Bearer x"}}},
		{name: "any authorization wins", cn: []string{alice}, headers: http.Header{"Authorization": {"Basic x"}}},
		{name: "write without a browser", method: http.MethodPost, cn: []string{alice}, want: alice, wantWebSocket: alice},
		{
			name: "write of an allowed origin", method: http.MethodPost, cn: []string{alice}, want: alice, wantWebSocket: alice,
			headers: http.Header{headerOrigin: {spa}, headerFetchSite: {"cross-site"}},
		},
		{
			name: "write of another site", method: http.MethodPost, cn: []string{alice},
			headers: http.Header{headerOrigin: {"https://evil.example"}, headerFetchSite: {"cross-site"}},
		},
		{
			name: "write of a sibling site", method: http.MethodDelete, cn: []string{alice},
			headers: http.Header{headerOrigin: {"https://evil.example.com"}, headerFetchSite: {"same-site"}},
		},
		{
			name: "write of another site in an old browser", method: http.MethodPost, cn: []string{alice},
			headers: http.Header{headerOrigin: {"https://evil.example"}},
		},
		{
			name: "same-origin write", method: http.MethodPost, cn: []string{alice}, want: alice, wantWebSocket: alice,
			headers: http.Header{headerOrigin: {"https://example.com"}, headerFetchSite: {"same-origin"}},
		},
		{name: "websocket handshake", cn: []string{alice}, headers: upgrade, wantWebSocket: alice},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			r := httptest.NewRequestWithContext(t.Context(), cmp.Or(tt.method, http.MethodGet), "/", nil)
			r.RemoteAddr = proxy

			if tt.peer != "" {
				r.RemoteAddr = tt.peer
			}

			maps.Copy(r.Header, tt.headers)

			for _, cn := range tt.cn {
				r.Header.Add(header, cn)
			}

			a := auth
			if tt.off {
				a = proxyauth.Authenticator{}
			}

			if got, ok := a.CommonName(r); got != tt.want || ok != (tt.want != "") {
				t.Errorf("CommonName = %q, %v, want %q", got, ok, tt.want)
			}

			if got, ok := a.CommonNameForWebSocket(r); got != tt.wantWebSocket || ok != (tt.wantWebSocket != "") {
				t.Errorf("CommonNameForWebSocket = %q, %v, want %q", got, ok, tt.wantWebSocket)
			}
		})
	}
}

func TestConfig_Validate(t *testing.T) {
	t.Parallel()

	trusted := prefixes(t, "10.0.0.1")

	tests := []struct {
		name      string
		cfg       proxyauth.Config
		wantMatch proxyauth.Match
		wantErr   string
	}{
		{name: "off", wantMatch: proxyauth.MatchUsername},
		{name: "on", cfg: proxyauth.Config{Header: " " + header + " ", Match: " Email ", TrustedProxies: trusted}, wantMatch: proxyauth.MatchEmail},
		{name: "blank header is off", cfg: proxyauth.Config{Header: "  "}, wantMatch: proxyauth.MatchUsername},
		{name: "no trusted proxies", cfg: proxyauth.Config{Header: header}, wantErr: "TRUSTED_PROXIES"},
		{name: "unknown match", cfg: proxyauth.Config{Match: "mail"}, wantErr: "PROXY_AUTH_MATCH"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			cfg := tt.cfg
			_, newErr := proxyauth.New(tt.cfg, nil)
			err := cfg.Validate()

			if (err == nil) != (newErr == nil) {
				t.Errorf("Validate = %v, but New = %v", err, newErr)
			}

			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("err = %v, want one naming %s", err, tt.wantErr)
				}

				return
			}

			if err != nil {
				t.Fatal(err)
			}

			if cfg.Match != tt.wantMatch || cfg.Header != strings.TrimSpace(tt.cfg.Header) || cfg.Enabled() != (cfg.Header != "") {
				t.Errorf("normalized to %+v", cfg)
			}
		})
	}
}

func TestPrefixes_UnmarshalText(t *testing.T) {
	t.Parallel()

	got := prefixes(t, "10.0.0.5, 192.168.1.0/16 ::ffff:10.0.0.6,,::1").Strings()
	if want := []string{"10.0.0.5/32", "192.168.0.0/16", "10.0.0.6/32", "::1/128"}; !slices.Equal(got, want) {
		t.Errorf("prefixes = %q, want %q", got, want)
	}

	for _, bad := range []string{"10.0.0.0/33", "not-an-ip", "300.1.1.1", "10.0.0.1, x"} {
		var p proxyauth.Prefixes
		if err := p.UnmarshalText([]byte(bad)); err == nil {
			t.Errorf("%q: expected an error", bad)
		}
	}
}

func TestNew_InvalidOrigin(t *testing.T) {
	t.Parallel()

	origins := []string{"spa.example.com"}

	if _, err := proxyauth.New(proxyauth.Config{Header: header, TrustedProxies: prefixes(t, "10.0.0.1")}, origins); err == nil {
		t.Error("an origin without a scheme was accepted")
	}

	if _, err := proxyauth.New(proxyauth.Config{}, origins); err != nil {
		t.Errorf("turned off, the origins don't matter: %v", err)
	}
}
