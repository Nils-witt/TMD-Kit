package health

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"time"
)

// CommandName is the subcommand that probes the running server, e.g.
//
//	if len(os.Args) > 1 && os.Args[1] == health.CommandName {
//		os.Exit(health.Command(os.Stderr, "HTTP_ADDR", ":8080"))
//	}
//
// The images are distroless, with no shell or HTTP client, so their
// HEALTHCHECK runs the binary itself.
const CommandName = "healthcheck"

// probeTimeout bounds the healthcheck subcommand.
const probeTimeout = 3 * time.Second

// Command probes GET /health of the server listening on the address in the
// environment variable addrEnv (defaultAddr when unset), reports a failure
// to w and returns the exit code: 0 when healthy. It reads the variable
// directly rather than the service's config, which would demand the whole
// configuration.
func Command(w io.Writer, addrEnv, defaultAddr string) int {
	addr := os.Getenv(addrEnv)
	if addr == "" {
		addr = defaultAddr
	}

	ctx, cancel := context.WithTimeout(context.Background(), probeTimeout)
	defer cancel()

	if err := Probe(ctx, addr, LivePath); err != nil {
		_, _ = fmt.Fprintln(w, err)
		return 1
	}

	return 0
}

// Probe GETs path from the server listening on listenAddr over loopback and
// returns nil on 200.
func Probe(ctx context.Context, listenAddr, path string) error {
	url := "http://" + loopbackAddr(listenAddr) + path

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, http.NoBody) //nolint:gosec // G704: our own loopback port, from the operator's listen address
	if err != nil {
		return fmt.Errorf("healthcheck: %w", err)
	}

	resp, err := http.DefaultClient.Do(req) //nolint:gosec // G704: see above
	if err != nil {
		return fmt.Errorf("healthcheck: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("healthcheck: %s returned %s", url, resp.Status)
	}

	return nil
}

// loopbackAddr turns a listen address into one to dial: an empty or
// unspecified host (":8080", "0.0.0.0:8080", "[::]:8080") becomes 127.0.0.1.
func loopbackAddr(listen string) string {
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		return listen
	}

	if ip := net.ParseIP(host); host == "" || (ip != nil && ip.IsUnspecified()) {
		host = "127.0.0.1"
	}

	return net.JoinHostPort(host, port)
}
