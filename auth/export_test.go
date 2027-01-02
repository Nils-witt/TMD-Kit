package auth

import "time"

// SetNow overrides l's clock.
func (l *FailureLimiter) SetNow(now func() time.Time) { l.now = now }
