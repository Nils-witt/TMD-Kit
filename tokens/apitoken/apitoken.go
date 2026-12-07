// Package apitoken issues and checks the static API tokens of a TMD service,
// "tmd_<service>_api_…": long-lived credentials a user or a service account
// uses in place of an OIDC access token, e.g. in scripts or another
// service's configuration. A token acts as its owner.
package apitoken

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"nilswitt.dev/tmd-kit/tokens"
	"nilswitt.dev/tmd-kit/tokens/internal/tokendb"
)

const table = "api_tokens"

// usageInterval is how often last_used_at is recorded at most.
const usageInterval = time.Minute

// CreatedByDiscovery is the CreatedBy of the tokens Replace issues.
const CreatedByDiscovery = "servicebus"

// Service manages the static API tokens of one TMD service. It is safe for
// concurrent use.
type Service struct {
	pool    *pgxpool.Pool
	service string
	log     *slog.Logger
	now     func() time.Time
}

// New returns the Service of the TMD service with the short name service
// (e.g. "tiles"), storing in pool's database (see tokens.Migrate).
func New(pool *pgxpool.Pool, service string, log *slog.Logger) *Service {
	if log == nil {
		log = slog.Default()
	}

	return &Service{pool: pool, service: service, log: log, now: time.Now}
}

// Prefix is what this service's API tokens start with.
func (s *Service) Prefix() string { return tokens.Prefix(s.service, tokens.KindAPI) }

// Spec describes a token to issue.
type Spec struct {
	// Owner is the OIDC sub of a user, or "service:<client>".
	Owner string
	Name  string
	// CreatedBy is the OIDC sub of who issues it.
	CreatedBy string
	// ExpiresAt is nil for a token that never expires.
	ExpiresAt *time.Time
}

// Issue creates a token and returns it with its secret, which is not
// stored and cannot be read again. Who may issue for whom is the caller's
// to check (see tokenhttp).
func (s *Service) Issue(ctx context.Context, spec Spec) (tokens.Token, string, error) {
	return s.issue(ctx, s.pool, spec, s.now().UTC())
}

// issue stores a token issued at now; Replace passes the now its expiry is
// computed from, so a short ttl is not already past.
func (s *Service) issue(ctx context.Context, q tokendb.Querier, spec Spec, now time.Time) (tokens.Token, string, error) {
	name, err := tokens.CheckSpec(spec.Name, spec.ExpiresAt, now)
	if err != nil {
		return tokens.Token{}, "", err
	}

	if spec.Owner == "" || spec.CreatedBy == "" {
		return tokens.Token{}, "", fmt.Errorf("%w: a token needs an owner and an issuer", tokens.ErrInvalid)
	}

	secret, err := tokens.Generate(s.service, tokens.KindAPI)
	if err != nil {
		return tokens.Token{}, "", err
	}

	id, err := tokendb.NewID()
	if err != nil {
		return tokens.Token{}, "", err
	}

	t := tokens.Token{
		ID: id, Owner: spec.Owner, OwnerKind: tokens.OwnerKindOf(spec.Owner), Name: name, Hint: tokens.Hint(secret),
		CreatedBy: spec.CreatedBy, CreatedAt: now.Truncate(time.Microsecond), ExpiresAt: spec.ExpiresAt,
	}

	if err := tokendb.Insert(ctx, q, table, t, tokens.Hash(secret)); err != nil {
		return tokens.Token{}, "", err
	}

	return t, secret, nil
}

// List returns the active tokens of owner, newest first.
func (s *Service) List(ctx context.Context, owner string) ([]tokens.Token, error) {
	return tokendb.List(ctx, s.pool, table, owner)
}

// Revoke revokes the token id of owner. Another owner's token is
// tokens.ErrNotFound.
func (s *Service) Revoke(ctx context.Context, owner, id string) error {
	return tokendb.Revoke(ctx, s.pool, table, owner, id)
}

// Replace issues a token named name for owner, valid for ttl (0 for ever),
// revoking the active ones of the same name in the same transaction. The
// service discovery code uses it to hand a fresh token to another service
// on each request (owner "service:<client>", name "auto:<instance>").
func (s *Service) Replace(ctx context.Context, owner, name string, ttl time.Duration) (string, time.Time, error) {
	var expiresAt *time.Time

	now := s.now().UTC()
	if ttl > 0 {
		at := now.Add(ttl).Truncate(time.Microsecond)
		expiresAt = &at
	}

	var secret string

	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := tokendb.RevokeNamed(ctx, tx, table, owner, name); err != nil {
			return err
		}

		var err error

		_, secret, err = s.issue(ctx, tx, Spec{Owner: owner, Name: name, CreatedBy: CreatedByDiscovery, ExpiresAt: expiresAt}, now)

		return err
	})
	if err != nil {
		return "", time.Time{}, fmt.Errorf("replacing token %q of %s: %w", name, owner, err)
	}

	if expiresAt == nil {
		return secret, time.Time{}, nil
	}

	return secret, *expiresAt, nil
}

// Authenticate returns the active, unexpired token raw. Failures wrap
// tokens.ErrUnauthenticated unless the database failed.
func (s *Service) Authenticate(ctx context.Context, raw string) (tokens.Token, error) {
	if !tokens.HasKind(raw, s.service, tokens.KindAPI) {
		return tokens.Token{}, fmt.Errorf("%w: not an API token of %s", tokens.ErrUnauthenticated, s.service)
	}

	t, err := tokendb.ByHash(ctx, s.pool, table, tokens.Hash(raw))
	if err != nil {
		return tokens.Token{}, err
	}

	now := s.now()
	if t.Expired(now) {
		return tokens.Token{}, fmt.Errorf("%w: token %s has expired", tokens.ErrUnauthenticated, t.ID)
	}

	if err := tokendb.Touch(ctx, s.pool, table, t.ID, now, usageInterval); err != nil && !errors.Is(err, context.Canceled) {
		// The request may go ahead; only the usage record is stale.
		s.log.WarnContext(ctx, "recording an API token's use failed", "token", t.ID, "error", err)
	}

	return t, nil
}
