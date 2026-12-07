package health_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"

	"nilswitt.dev/tmd-kit/buildinfo"
	"nilswitt.dev/tmd-kit/health"
)

func newEngine(ready *health.Readiness, status *health.Status) *gin.Engine {
	gin.SetMode(gin.TestMode)

	r := gin.New()
	health.Register(r, ready, status)

	return r
}

func get(t *testing.T, h http.Handler, path string) (int, map[string]any) {
	t.Helper()

	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, http.NoBody))

	var body map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("%s: %v: %s", path, err, w.Body)
	}

	return w.Code, body
}

func TestLive(t *testing.T) {
	t.Parallel()

	failing := health.Check{Name: "db", Check: func(context.Context) error { return errors.New("down") }}
	r := newEngine(health.NewReadiness("i1", failing), health.NewStatus(buildinfo.Info{}, "i1"))

	// A failing dependency never fails liveness.
	if code, body := get(t, r, health.LivePath); code != http.StatusOK || body["status"] != "ok" {
		t.Errorf("GET /health = %d %v", code, body)
	}
}

func TestReadiness(t *testing.T) {
	t.Parallel()

	var dbErr error

	ready := health.NewReadiness("i1", health.Check{Name: "db", Check: func(context.Context) error { return dbErr }})
	r := newEngine(ready, health.NewStatus(buildinfo.Info{}, "i1"))

	if code, body := get(t, r, health.ReadyPath); code != http.StatusOK || body["status"] != "ready" || body["instance"] != "i1" {
		t.Errorf("ready: %d %v", code, body)
	}

	dbErr = errors.New("down")

	if code, body := get(t, r, health.ReadyPath); code != http.StatusServiceUnavailable || body["detail"] != "not ready: db" {
		t.Errorf("failing check: %d %v", code, body)
	}

	dbErr = nil

	ready.Drain()

	if code, body := get(t, r, health.ReadyPath); code != http.StatusServiceUnavailable || body["detail"] != "shutting down" {
		t.Errorf("draining: %d %v", code, body)
	}
}

func TestStatus(t *testing.T) {
	t.Parallel()

	info := buildinfo.Info{Version: "v1.2.3", Commit: "abc", BuildTime: "2026-12-07T12:00:00Z", GoVersion: "go1.27.4"}
	status := health.NewStatus(info, "i1").With("discovery", func(context.Context) any { return "connected" })
	r := newEngine(health.NewReadiness("i1"), status)

	code, body := get(t, r, health.StatusPath)
	if code != http.StatusOK {
		t.Fatalf("status %d", code)
	}

	want := map[string]any{
		"version": "v1.2.3", "commit": "abc", "commit_time": "", "build_time": "2026-12-07T12:00:00Z",
		"modified": false, "go_version": "go1.27.4", "instance": "i1", "discovery": "connected",
	}
	for k, v := range want {
		if body[k] != v {
			t.Errorf("%s = %v, want %v", k, body[k], v)
		}
	}

	if len(body) != len(want) {
		t.Errorf("fields %v, want those of %v", body, want)
	}
}

func TestStatusWithRejectsTakenNames(t *testing.T) {
	t.Parallel()

	for _, name := range []string{"version", "instance", "twice"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			defer func() {
				if recover() == nil {
					t.Errorf("With(%q) did not panic", name)
				}
			}()

			s := health.NewStatus(buildinfo.Info{}, "i1").With("twice", func(context.Context) any { return nil })
			s.With(name, func(context.Context) any { return nil })
		})
	}
}
