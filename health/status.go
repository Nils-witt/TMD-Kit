package health

import (
	"context"
	"fmt"
	"net/http"
	"slices"

	"github.com/gin-gonic/gin"

	"nilswitt.dev/tmd-kit/buildinfo"
)

// statusFields are the members of every /api/status response. A field a
// service adds must not reuse one.
var statusFields = []string{"version", "commit", "commit_time", "build_time", "modified", "go_version", "instance"}

// Status answers GET /api/status: the build of the running binary (the
// fields of buildinfo.Info), the instance, and what the service adds with
// With.
type Status struct {
	info     buildinfo.Info
	instance string
	extra    []statusField
}

type statusField struct {
	name  string
	value func(ctx context.Context) any
}

// NewStatus returns a Status reporting info for the instance.
func NewStatus(info buildinfo.Info, instance string) *Status {
	return &Status{info: info, instance: instance}
}

// With adds the field name, computed on every request by value, and returns
// s. It panics when name is a standard field or added twice: that is a
// wiring mistake.
func (s *Status) With(name string, value func(ctx context.Context) any) *Status {
	if slices.Contains(statusFields, name) || slices.ContainsFunc(s.extra, func(f statusField) bool { return f.name == name }) {
		panic(fmt.Sprintf("health: status field %q is taken", name))
	}

	s.extra = append(s.extra, statusField{name: name, value: value})

	return s
}

// Serve writes the status.
func (s *Status) Serve(c *gin.Context) {
	out := map[string]any{
		"version": s.info.Version, "commit": s.info.Commit, "commit_time": s.info.CommitTime,
		"build_time": s.info.BuildTime, "modified": s.info.Modified, "go_version": s.info.GoVersion,
		"instance": s.instance,
	}

	for _, f := range s.extra {
		out[f.name] = f.value(c.Request.Context())
	}

	c.JSON(http.StatusOK, out)
}
