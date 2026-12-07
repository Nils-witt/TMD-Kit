// Package health serves the same probe and status endpoints in every TMD
// service, and runs the healthcheck subcommand of its distroless image:
//
//	GET /health      liveness: 200 while the process serves HTTP
//	GET /ready       readiness: 200 while every check passes and the
//	                 instance is not draining for shutdown, else 503
//	GET /api/status  the build (version, commit, build time), the instance
//	                 and fields the service adds
package health

import (
	"context"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"github.com/gin-gonic/gin"

	"nilswitt.dev/tmd-kit/internal/problem"
)

// Paths of the endpoints.
const (
	LivePath   = "/health"
	ReadyPath  = "/ready"
	StatusPath = "/api/status"
)

// checkTimeout bounds each readiness check.
const checkTimeout = 2 * time.Second

// Response is the body of /health, and of /ready when ready.
type Response struct {
	Status   string `json:"status"`
	Instance string `json:"instance,omitempty"`
}

// Live answers GET /health: the process is up and serving HTTP. It checks
// no dependency, so an outage of one never has the instance restarted.
func Live(c *gin.Context) {
	c.JSON(http.StatusOK, Response{Status: "ok"})
}

// Check is a dependency the instance needs to serve requests.
type Check struct {
	Name  string
	Check func(ctx context.Context) error
}

// Readiness answers GET /ready: whether a load balancer should send this
// instance requests. It is not while draining before shutdown or while a
// check fails.
type Readiness struct {
	instance string
	checks   []Check
	draining atomic.Bool
}

// NewReadiness returns a Readiness for the instance running checks.
func NewReadiness(instance string, checks ...Check) *Readiness {
	return &Readiness{instance: instance, checks: checks}
}

// Drain makes the instance answer not ready from now on.
func (r *Readiness) Drain() { r.draining.Store(true) }

// Serve answers 200 when ready, else 503 naming what is not.
func (r *Readiness) Serve(c *gin.Context) {
	if r.draining.Load() {
		problem.Write(c, http.StatusServiceUnavailable, "shutting down")
		return
	}

	var failed []string

	for _, ch := range r.checks {
		ctx, cancel := context.WithTimeout(c.Request.Context(), checkTimeout)
		err := ch.Check(ctx)

		cancel()

		if err != nil {
			failed = append(failed, ch.Name)
		}
	}

	if len(failed) > 0 {
		problem.Write(c, http.StatusServiceUnavailable, "not ready: "+strings.Join(failed, ", "))
		return
	}

	c.JSON(http.StatusOK, Response{Status: "ready", Instance: r.instance})
}

// Register serves the three endpoints on r, for GET and HEAD, without
// authentication: put them outside the service's auth middleware.
func Register(r gin.IRoutes, ready *Readiness, status *Status) {
	for path, h := range map[string]gin.HandlerFunc{LivePath: Live, ReadyPath: ready.Serve, StatusPath: status.Serve} {
		r.GET(path, h)
		r.HEAD(path, h)
	}
}
