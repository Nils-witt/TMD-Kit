package health

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestLoopbackAddr(t *testing.T) {
	t.Parallel()

	for listen, want := range map[string]string{
		":8080":          "127.0.0.1:8080",
		"0.0.0.0:8080":   "127.0.0.1:8080",
		"[::]:8080":      "127.0.0.1:8080",
		"127.0.0.1:9000": "127.0.0.1:9000",
		"[::1]:9000":     "[::1]:9000",
		"example:80":     "example:80",
	} {
		if got := loopbackAddr(listen); got != want {
			t.Errorf("loopbackAddr(%q) = %q, want %q", listen, got, want)
		}
	}
}

func TestProbe(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != LivePath {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	}))
	t.Cleanup(srv.Close)

	addr := strings.TrimPrefix(srv.URL, "http://")

	if err := Probe(t.Context(), addr, LivePath); err != nil {
		t.Errorf("healthy server: %v", err)
	}

	if err := Probe(t.Context(), addr, ReadyPath); err == nil {
		t.Error("a 503 passed")
	}
}

func TestCommand(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(srv.Close)

	t.Setenv("TEST_HEALTH_ADDR", strings.TrimPrefix(srv.URL, "http://"))

	var out strings.Builder
	if code := Command(&out, "TEST_HEALTH_ADDR", ":1"); code != 0 {
		t.Errorf("exit %d: %s", code, out.String())
	}

	t.Setenv("TEST_HEALTH_ADDR", "")

	if code := Command(&out, "TEST_HEALTH_ADDR", "127.0.0.1:1"); code != 1 || out.Len() == 0 {
		t.Errorf("unreachable server: exit %d, output %q", code, out.String())
	}
}
