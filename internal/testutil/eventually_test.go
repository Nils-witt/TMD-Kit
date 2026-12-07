package testutil_test

import (
	"sync/atomic"
	"testing"
	"time"

	"nilswitt.dev/tmd-kit/internal/testutil"
)

func TestEventuallyWaitsForTheCondition(t *testing.T) {
	t.Parallel()

	var calls atomic.Int32

	testutil.Eventually(t, time.Second, "the third call", func() bool { return calls.Add(1) >= 3 })

	if n := calls.Load(); n != 3 {
		t.Errorf("condition checked %d times, want 3", n)
	}
}

// failRecorder records a Fatalf instead of ending the test.
type failRecorder struct {
	testing.TB
	failed bool
}

func (r *failRecorder) Helper() {}

func (r *failRecorder) Fatalf(string, ...any) { r.failed = true }

func TestEventuallyFailsAfterTheTimeout(t *testing.T) {
	t.Parallel()

	r := &failRecorder{TB: t}
	start := time.Now()

	testutil.Eventually(r, 30*time.Millisecond, "never", func() bool { return r.failed })

	if !r.failed {
		t.Error("Eventually did not fail")
	}

	if time.Since(start) < 30*time.Millisecond {
		t.Error("Eventually failed before the timeout")
	}
}
