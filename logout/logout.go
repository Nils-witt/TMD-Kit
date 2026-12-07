// Package logout applies sign-outs at the OpenID provider in a TMD service:
// those announced to it by OpenID Connect back-channel logout tokens, and
// those another service received, which arrive over the message broker (see
// logoutbus). Each revokes the provider's access tokens issued before it,
// and ends the service's own sessions started before it when it has any.
package logout

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"time"
)

// ErrInvalid marks a logout token or message that is not accepted. A
// logoutbus message failing with it is dropped instead of delivered again.
var ErrInvalid = errors.New("logout: invalid")

// ErrBrokerUnavailable is returned by a Broadcaster that is not connected to
// its broker.
var ErrBrokerUnavailable = errors.New("logout: message broker unavailable")

// Logout is a sign-out at the OpenID provider, announced by an OpenID
// Connect back-channel logout token sent to this or another service. It
// revokes the access tokens and sessions of the provider session SID, or of
// every session of Subject when SID is empty.
type Logout struct {
	// ID identifies the logout across services, so receiving it twice
	// changes nothing.
	ID string
	// Issuer issued the logout token. Subjects are matched across issuers:
	// the provider gives a user the same sub in every application.
	Issuer  string
	Subject string
	SID     string
	// IssuedAt is the logout token's iat, on the provider's clock.
	IssuedAt time.Time
	// Origin is the service that received the logout token.
	Origin string
}

// logoutClockSkew tolerates a provider clock running behind this one when
// comparing local session start times with a logout's IssuedAt.
const logoutClockSkew = 2 * time.Minute

// RevokesToken reports whether l revokes an access token of subject in the
// provider session sid, issued at issuedAt (both on the provider's clock). A
// token without iat (zero issuedAt) counts as issued before. A token without
// sid is revoked by a logout of its subject, even when that logout names a
// single session: which session it belongs to is unknown.
func (l Logout) RevokesToken(subject, sid string, issuedAt time.Time) bool {
	if issuedAt.After(l.IssuedAt) {
		return false
	}

	return l.matches(subject, sid)
}

// RevokesSessionsBefore is the time sessions started on this service's clock
// must not be after for l to end them: the logout's iat plus a clock skew,
// but never later than now, so neither a late nor a replayed logout ends a
// session started after it.
func (l Logout) RevokesSessionsBefore(now time.Time) time.Time {
	if before := l.IssuedAt.Add(logoutClockSkew); before.Before(now) {
		return before
	}

	return now
}

// RevokesSession reports whether l ends a session of subject in the provider
// session sid started at startedAt (on this service's clock) when applied at
// now.
func (l Logout) RevokesSession(subject, sid string, startedAt, now time.Time) bool {
	if startedAt.After(l.RevokesSessionsBefore(now)) {
		return false
	}

	return l.matches(subject, sid)
}

func (l Logout) matches(subject, sid string) bool {
	if l.SID != "" && sid != "" {
		return l.SID == sid && (l.Subject == "" || l.Subject == subject)
	}

	return l.Subject != "" && l.Subject == subject
}

// ID is the ID of the logout announced by the logout token jti of issuer:
// the same in every service that receives the token, so a logout reaching a
// service twice (directly and over the broker) is applied once.
func ID(issuer, jti string) string {
	sum := sha256.Sum256([]byte(issuer + "\x00" + jti))
	return hex.EncodeToString(sum[:])
}
