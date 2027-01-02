package proxyauth_test

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestPrefixes_ClientAddr(t *testing.T) {
	t.Parallel()

	const (
		forwardedFor = "X-Forwarded-For"
		client       = "203.0.113.7"
	)

	tests := []struct {
		name    string
		peer    string
		headers http.Header
		want    string
	}{
		{name: "direct", peer: "203.0.113.7:80", want: client},
		{name: "direct without a port", peer: client, want: client},
		{name: "ipv6", peer: "[2001:db8::1]:80", want: "2001:db8::1"},
		{name: "trusted proxy", peer: proxy, headers: http.Header{forwardedFor: {client}}, want: client},
		{name: "a spoofed entry comes first", peer: proxy, headers: http.Header{forwardedFor: {"198.51.100.1, " + client}}, want: client},
		{name: "two proxies", peer: proxy, headers: http.Header{forwardedFor: {client, "10.0.0.2"}}, want: client},
		{name: "real ip", peer: proxy, headers: http.Header{"X-Real-Ip": {client}}, want: client},
		{name: "trusted proxy naming nobody", peer: proxy},
		{name: "malformed", peer: proxy, headers: http.Header{forwardedFor: {client + ", x"}}},
		{name: "a proxy that is not trusted", peer: "192.0.2.1:80", headers: http.Header{forwardedFor: {client}}},
		{name: "unparsable peer", peer: "@"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
			r.RemoteAddr = tt.peer

			if tt.headers != nil {
				r.Header = tt.headers
			}

			got, ok := prefixes(t, "10.0.0.0/8").ClientAddr(r)
			if ok != (tt.want != "") || ok && got.String() != tt.want {
				t.Errorf("ClientAddr = %s, %t, want %q", got, ok, tt.want)
			}
		})
	}
}
