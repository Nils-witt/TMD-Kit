// Package testutil holds helpers the tests of several kit packages share.
package testutil

import (
	"testing"
	"time"
)

// pollInterval is how often Eventually checks its condition.
const pollInterval = 10 * time.Millisecond

// Eventually waits until cond holds, checking it every pollInterval, and
// fails t naming what if it does not within timeout. It is for state that
// another goroutine or process changes, which the test cannot wait on
// directly.
func Eventually(tb testing.TB, timeout time.Duration, what string, cond func() bool) {
	tb.Helper()

	deadline := time.Now().Add(timeout)
	for !cond() {
		if time.Now().After(deadline) {
			tb.Fatalf("timed out waiting for %s", what)
		}

		time.Sleep(pollInterval)
	}
}
