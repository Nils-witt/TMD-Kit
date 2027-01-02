package logout

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"
)

// DefaultRetention is how long a logout is remembered: longer than any
// access token or offline pass it revokes lives (see CheckRetention).
const DefaultRetention = 48 * time.Hour

// retentionMargin is how much longer a logout must be remembered than what it
// revokes lives: a pass may still be issued until the logout arrives, and
// clocks differ.
const retentionMargin = 5 * time.Minute

// CheckRetention reports an error if logouts kept for retention
// (OIDC_LOGOUT_RETENTION) are forgotten while a credential they revoke is
// still valid: an access token or offline pass, each valid for at most one of
// lifetimes. Such a credential would work again.
func CheckRetention(retention time.Duration, lifetimes ...time.Duration) error {
	for _, l := range lifetimes {
		if retention < l+retentionMargin {
			return fmt.Errorf("OIDC_LOGOUT_RETENTION %s must be at least %s: the access tokens and offline passes a logout revokes live up to %s",
				retention, l+retentionMargin, l)
		}
	}

	return nil
}

// syncInterval is how often the logouts other instances stored are
// loaded, and the unannounced ones announced again.
const syncInterval = 5 * time.Second

// TokenVerifier verifies OpenID Connect back-channel logout tokens.
// Errors wrap ErrInvalid for a token that is not accepted.
type TokenVerifier interface {
	VerifyLogoutToken(ctx context.Context, rawToken string) (Logout, error)
}

// Store stores the logouts, which outlive a restart and reach the
// other instances, and is the outbox of those to announce.
type Store interface {
	// Add stores l unless its ID is known; announce marks it to be
	// announced. It reports whether l was new.
	Add(ctx context.Context, l Logout, announce bool) (bool, error)
	// Since returns the logouts issued after t.
	Since(ctx context.Context, t time.Time) ([]Logout, error)
	// Unannounced returns the logouts still to announce.
	Unannounced(ctx context.Context) ([]Logout, error)
	// MarkAnnounced records that the logout id was announced.
	MarkAnnounced(ctx context.Context, id string) error
	// DeleteBefore forgets the logouts issued before t.
	DeleteBefore(ctx context.Context, t time.Time) error
}

// SessionEnder ends the sessions a logout revokes.
type SessionEnder interface {
	// EndForLogout ends the active sessions l revokes (see
	// Logout.RevokesSession) and returns how many.
	EndForLogout(ctx context.Context, l Logout, now time.Time) (int, error)
}

// Broadcaster announces logouts to the other services. Publish
// returns once the broker accepted l.
type Broadcaster interface {
	Publish(ctx context.Context, l Logout) error
}

// Service applies sign-outs at the OpenID provider: those announced to
// this service by back-channel logout tokens, and those other services
// received, which arrive through the Broadcaster's broker. Each revokes the
// access tokens issued before it and ends the sessions started before it.
// It is safe for concurrent use.
type Service struct {
	origin    string
	verifier  TokenVerifier
	store     Store
	sessions  SessionEnder
	broadcast Broadcaster
	retention time.Duration
	log       *slog.Logger
	now       func() time.Time
	// announce wakes the announcer when a logout is to be announced.
	announce chan struct{}

	mu      sync.RWMutex
	logouts map[string]Logout
}

// Deps are the dependencies of a Service.
type Deps struct {
	// Origin names this service in the logouts it announces: its short
	// name, e.g. "api" or "tiles".
	Origin   string
	Verifier TokenVerifier
	Store    Store
	// Sessions is nil for a service without sessions of its own: its
	// logouts only revoke access tokens.
	Sessions SessionEnder
	// Broadcast is nil when the logouts are not shared with other services.
	Broadcast Broadcaster
	// Retention is how long logouts are kept; zero is DefaultRetention.
	Retention time.Duration
	// Log defaults to slog.Default().
	Log *slog.Logger
}

// New creates a Service. Call Load before serving requests, and Run to keep
// it in sync.
func New(d Deps) *Service {
	if d.Retention <= 0 {
		d.Retention = DefaultRetention
	}

	if d.Log == nil {
		d.Log = slog.Default()
	}

	return &Service{
		origin: d.Origin, verifier: d.Verifier, store: d.Store, sessions: d.Sessions, broadcast: d.Broadcast,
		retention: d.Retention, log: d.Log, now: time.Now,
		announce: make(chan struct{}, 1), logouts: map[string]Logout{},
	}
}

// BackchannelLogout applies the logout rawToken announces and queues it for
// the other services. A token that is not accepted wraps ErrInvalid.
func (s *Service) BackchannelLogout(ctx context.Context, rawToken string) error {
	l, err := s.verifier.VerifyLogoutToken(ctx, rawToken)
	if err != nil {
		return err
	}

	l.Origin = s.origin
	if err := s.apply(ctx, l, s.broadcast != nil); err != nil {
		return err
	}

	if s.broadcast != nil {
		select {
		case s.announce <- struct{}{}:
		default:
		}
	}

	return nil
}

// Receive applies a logout another service (or instance) announced.
func (s *Service) Receive(ctx context.Context, l Logout) error {
	if l.ID == "" || (l.Subject == "" && l.SID == "") || l.IssuedAt.IsZero() {
		return fmt.Errorf("%w: logout needs an id, a subject or sid, and its time", ErrInvalid)
	}

	if l.IssuedAt.Before(s.now().Add(-s.retention)) {
		return nil // anything it revokes has expired
	}

	return s.apply(ctx, l, false)
}

func (s *Service) apply(ctx context.Context, l Logout, announce bool) error {
	added, err := s.store.Add(ctx, l, announce)
	if err != nil {
		return fmt.Errorf("storing logout: %w", err)
	}

	s.remember(l)

	ended := 0
	if s.sessions != nil {
		if ended, err = s.sessions.EndForLogout(ctx, l, s.now()); err != nil {
			return fmt.Errorf("ending sessions of logout: %w", err)
		}
	}

	if added || ended > 0 {
		s.log.InfoContext(ctx, "provider logout applied", "logout_id", l.ID, "origin", l.Origin,
			"by_sid", l.SID != "", "sessions_ended", ended)
	}

	return nil
}

func (s *Service) remember(l Logout) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.logouts[l.ID] = l
}

// Revoked reports whether a logout revoked the access token of subject in
// the provider session sid, issued at issuedAt (the token's sub, sid and
// iat). Only provider-issued tokens are subject to logouts: callers
// authenticated otherwise (static tokens, a trusted proxy) are never
// revoked by one, so callers check those apart.
func (s *Service) Revoked(subject, sid string, issuedAt time.Time) bool {
	if subject == "" && sid == "" {
		return false
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	for _, l := range s.logouts {
		if l.RevokesToken(subject, sid, issuedAt) {
			return true
		}
	}

	return false
}

// Load reads the logouts still in effect from the repository.
func (s *Service) Load(ctx context.Context) error {
	cutoff := s.now().Add(-s.retention)

	list, err := s.store.Since(ctx, cutoff)
	if err != nil {
		return fmt.Errorf("loading logouts: %w", err)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	for id, l := range s.logouts {
		if l.IssuedAt.Before(cutoff) {
			delete(s.logouts, id)
		}
	}

	for _, l := range list {
		s.logouts[l.ID] = l
	}

	return nil
}

// Run keeps the logouts in sync until ctx is done: it loads those the other
// instances stored, forgets expired ones and announces the unannounced. It
// is meant to run in its own goroutine.
func (s *Service) Run(ctx context.Context) {
	tick := time.NewTicker(syncInterval)
	defer tick.Stop()

	for {
		if err := s.Load(ctx); err != nil && ctx.Err() == nil {
			s.log.WarnContext(ctx, "loading provider logouts failed", "error", err)
		}

		s.announceAll(ctx)

		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			s.prune(ctx)
		case <-s.announce:
		}
	}
}

func (s *Service) prune(ctx context.Context) {
	if err := s.store.DeleteBefore(ctx, s.now().Add(-s.retention)); err != nil && ctx.Err() == nil {
		s.log.WarnContext(ctx, "deleting expired provider logouts failed", "error", err)
	}
}

// announceAll publishes the unannounced logouts. One that fails stays
// unannounced, to be tried again on the next run.
func (s *Service) announceAll(ctx context.Context) {
	if s.broadcast == nil {
		return
	}

	list, err := s.store.Unannounced(ctx)
	if err != nil {
		if ctx.Err() == nil {
			s.log.WarnContext(ctx, "loading unannounced provider logouts failed", "error", err)
		}

		return
	}

	for _, l := range list {
		if err := s.broadcast.Publish(ctx, l); err != nil {
			if ctx.Err() == nil && !errors.Is(err, ErrBrokerUnavailable) {
				s.log.WarnContext(ctx, "announcing a provider logout failed", "logout_id", l.ID, "error", err)
			}

			return
		}

		if err := s.store.MarkAnnounced(ctx, l.ID); err != nil {
			s.log.WarnContext(ctx, "recording an announced provider logout failed", "logout_id", l.ID, "error", err)
			return
		}
	}
}
