package logout_test

import (
	"testing"
	"time"

	"nilswitt.dev/tmd-kit/logout"
)

func TestProviderLogoutRevokesToken(t *testing.T) {
	t.Parallel()

	at := time.Date(2026, 11, 22, 10, 0, 0, 0, time.UTC)
	bySubject := logout.Logout{Subject: userAlice, IssuedAt: at}
	bySID := logout.Logout{SID: "s1", IssuedAt: at}
	byBoth := logout.Logout{Subject: userAlice, SID: "s1", IssuedAt: at}

	tests := []struct {
		name     string
		logout   logout.Logout
		subject  string
		sid      string
		issuedAt time.Time
		want     bool
	}{
		{"subject, issued before", bySubject, userAlice, "s9", at.Add(-time.Minute), true},
		{"subject, issued at the same time", bySubject, userAlice, "", at, true},
		{"subject, issued after", bySubject, userAlice, "", at.Add(time.Second), false},
		{"other subject", bySubject, userBob, "", at.Add(-time.Minute), false},
		{"subject, no iat", bySubject, userAlice, "", time.Time{}, true},
		{"sid matches", bySID, userBob, "s1", at.Add(-time.Minute), true},
		{"other sid", bySID, userBob, "s2", at.Add(-time.Minute), false},
		{"sid logout, token without sid", bySID, userBob, "", at.Add(-time.Minute), false},
		{"both match", byBoth, userAlice, "s1", at.Add(-time.Minute), true},
		{"both, other session of the subject", byBoth, userAlice, "s2", at.Add(-time.Minute), false},
		{"both, same sid of another subject", byBoth, userBob, "s1", at.Add(-time.Minute), false},
		{"both, token without sid falls back to subject", byBoth, userAlice, "", at.Add(-time.Minute), true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			if got := tt.logout.RevokesToken(tt.subject, tt.sid, tt.issuedAt); got != tt.want {
				t.Errorf("RevokesToken(%q, %q, %v) = %t, want %t", tt.subject, tt.sid, tt.issuedAt, got, tt.want)
			}
		})
	}
}

func TestProviderLogoutRevokesSession(t *testing.T) {
	t.Parallel()

	at := time.Date(2026, 11, 22, 10, 0, 0, 0, time.UTC)
	l := logout.Logout{Subject: userAlice, IssuedAt: at}

	tests := []struct {
		name    string
		started time.Time
		now     time.Time
		want    bool
	}{
		{"started before", at.Add(-time.Hour), at.Add(time.Hour), true},
		{"started within the clock skew", at.Add(time.Minute), at.Add(time.Hour), true},
		{"started after the clock skew", at.Add(3 * time.Minute), at.Add(time.Hour), false},
		{"future iat is capped at now", at.Add(-time.Second), at.Add(-time.Minute), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			if got := l.RevokesSession(userAlice, "", tt.started, tt.now); got != tt.want {
				t.Errorf("RevokesSession(started %v, now %v) = %t, want %t", tt.started, tt.now, got, tt.want)
			}
		})
	}

	if l.RevokesSession(userBob, "", at.Add(-time.Hour), at) {
		t.Error("revokes a session of another subject")
	}
}

// TestID pins the logout ID every service derives from a logout token, so
// the copies of one logout received by several services match.
func TestID(t *testing.T) {
	t.Parallel()

	const want = "4777edefb6fbdcacf8c2240c70749b646d8b9023979f5f68caebe7b99cc7b692"
	if got := logout.ID("https://idp.example/application/o/tmd/", "jti-1"); got != want {
		t.Errorf("ID = %s, want %s", got, want)
	}

	if logout.ID("a", "bc") == logout.ID("ab", "c") {
		t.Error("issuer and jti are not separated")
	}
}
