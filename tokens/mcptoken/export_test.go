package mcptoken

import "time"

// SetNow replaces the service's clock, for tests of expiry. Call it before
// the service is used concurrently.
func (s *Service) SetNow(now func() time.Time) { s.now = now }
