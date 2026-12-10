// Package mcptoken issues and checks the MCP tokens of a TMD service,
// "tmd_<service>_mcp_…": credentials an MCP client uses on the service's
// /mcp endpoint, acting as their owner but only within the scopes granted.
//
// The service registers the scopes it offers and an Authorizer. A token
// never exceeds its owner's current rights: on every request the Authorizer
// says which of the granted scopes the owner still holds, and the token
// holds only those.
package mcptoken

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"nilswitt.dev/tmd-kit/tokens"
	"nilswitt.dev/tmd-kit/tokens/internal/tokendb"
)

const table = "mcp_tokens"

// usageInterval is how often last_used_at is recorded at most.
const usageInterval = time.Minute

// Authorizer tells which scopes the owner of a token holds now. The service
// implements it from its own rights model.
type Authorizer interface {
	// Held returns those of scopes that owner holds now. An error wrapping
	// tokens.ErrUnauthenticated rejects the token, e.g. for an owner who is
	// unknown or disabled.
	Held(ctx context.Context, owner string, scopes []string) ([]string, error)
}

// GrantChecker is an Authorizer that also checks a grant when a token is
// issued, beyond its shape: e.g. that the owner can work as the user
// function a "function:{id}@{scope}" grant names. An error wrapping
// tokens.ErrInvalid refuses the token.
type GrantChecker interface {
	CheckGrant(ctx context.Context, owner, scope string) error
}

// GrantSetChecker is an Authorizer that also checks the grants of a token
// to issue together, for rules no single grant shows: e.g. that a token
// works as at most one user function. It gets the grants sorted and without
// duplicates, after GrantChecker accepted each. An error wrapping
// tokens.ErrInvalid refuses the token.
type GrantSetChecker interface {
	CheckGrants(ctx context.Context, owner string, scopes []string) error
}

// Token is an MCP token with the scopes granted to it, or, from
// Authenticate, those of them its owner holds now.
type Token struct {
	tokens.Token
	Scopes []string
}

// Options configures a Service.
type Options struct {
	// Service is the short name of the TMD service, e.g. "tiles".
	Service string
	// Scopes are those the service offers.
	Scopes     []Scope
	Authorizer Authorizer
	Log        *slog.Logger
}

// Service manages the MCP tokens of one TMD service. It is safe for
// concurrent use.
type Service struct {
	pool     *pgxpool.Pool
	service  string
	registry registry
	auth     Authorizer
	log      *slog.Logger
	now      func() time.Time
}

// New returns the Service for opts, storing in pool's database (see
// tokens.Migrate).
func New(pool *pgxpool.Pool, opts Options) (*Service, error) {
	if opts.Authorizer == nil || len(opts.Scopes) == 0 {
		return nil, errors.New("mcptoken: scopes and an authorizer are required")
	}

	if opts.Log == nil {
		opts.Log = slog.Default()
	}

	return &Service{
		pool: pool, service: opts.Service, registry: newRegistry(slices.Clone(opts.Scopes)),
		auth: opts.Authorizer, log: opts.Log, now: time.Now,
	}, nil
}

// Prefix is what this service's MCP tokens start with.
func (s *Service) Prefix() string { return tokens.Prefix(s.service, tokens.KindMCP) }

// Scopes returns the scopes the service offers.
func (s *Service) Scopes() []Scope { return slices.Clone(s.registry.scopes) }

// Spec describes a token to issue.
type Spec struct {
	// Owner is the OIDC sub of the user the token acts as.
	Owner string
	Name  string
	// CreatedBy is the OIDC sub of who issues it.
	CreatedBy string
	ExpiresAt *time.Time
	// Scopes are the grants, each one of the service's scopes or matching
	// one. The owner need not hold them now: the token only ever gets
	// those the owner holds at the time of a request.
	Scopes []string
}

// Issue creates a token and returns it with its secret, which is not
// stored and cannot be read again.
func (s *Service) Issue(ctx context.Context, spec Spec) (Token, string, error) {
	now := s.now().UTC()

	name, err := tokens.CheckSpec(spec.Name, spec.ExpiresAt, now)
	if err != nil {
		return Token{}, "", err
	}

	if spec.Owner == "" || spec.CreatedBy == "" {
		return Token{}, "", fmt.Errorf("%w: a token needs an owner and an issuer", tokens.ErrInvalid)
	}

	scopes, err := s.checkScopes(ctx, spec.Owner, spec.Scopes)
	if err != nil {
		return Token{}, "", err
	}

	secret, err := tokens.Generate(s.service, tokens.KindMCP)
	if err != nil {
		return Token{}, "", err
	}

	id, err := tokendb.NewID()
	if err != nil {
		return Token{}, "", err
	}

	t := Token{
		ID: id, Owner: spec.Owner, OwnerKind: tokens.OwnerKindOf(spec.Owner), Name: name, Hint: tokens.Hint(secret),
		CreatedBy: spec.CreatedBy, CreatedAt: now.Truncate(time.Microsecond), ExpiresAt: spec.ExpiresAt, Scopes: scopes,
	}

	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := tokendb.Insert(ctx, tx, table, t.Token, tokens.Hash(secret)); err != nil {
			return err
		}

		if _, err := tx.Exec(ctx, `INSERT INTO mcp_token_scopes (token_id, scope) SELECT $1, unnest($2::text[])`, t.ID, scopes); err != nil {
			return fmt.Errorf("storing the scopes of a token: %w", err)
		}

		return nil
	})
	if err != nil {
		return Token{}, "", err
	}

	return t, secret, nil
}

// checkScopes validates the grants and returns them sorted without
// duplicates, never empty.
func (s *Service) checkScopes(ctx context.Context, owner string, scopes []string) ([]string, error) {
	if len(scopes) == 0 {
		return nil, fmt.Errorf("%w: a token needs at least one scope", tokens.ErrInvalid)
	}

	out := slices.Clone(scopes)
	slices.Sort(out)
	out = slices.Compact(out)

	for _, sc := range out {
		if err := s.checkGrant(ctx, owner, sc); err != nil {
			return nil, err
		}
	}

	if err := s.checkGrantSet(ctx, owner, out); err != nil {
		return nil, err
	}

	return out, nil
}

func (s *Service) checkGrant(ctx context.Context, owner, scope string) error {
	if !s.registry.grantable(scope) {
		return fmt.Errorf("%w: unknown scope %q", tokens.ErrInvalid, scope)
	}

	if checker, ok := s.auth.(GrantChecker); ok {
		return checker.CheckGrant(ctx, owner, scope)
	}

	return nil
}

// checkGrantSet runs the GrantSetChecker, if any, on sorted grants without
// duplicates.
func (s *Service) checkGrantSet(ctx context.Context, owner string, scopes []string) error {
	if checker, ok := s.auth.(GrantSetChecker); ok {
		return checker.CheckGrants(ctx, owner, slices.Clone(scopes))
	}

	return nil
}

// AddScope grants the active, unexpired token id one more scope, as a
// service does when a token limited to a list of things creates another
// and has to reach it. The scope is checked as Issue checks those of a new
// token, the GrantSetChecker with the token's other grants, so a token
// never holds what Issue would refuse. A scope the token has already is no
// error. An unknown, revoked or expired token is tokens.ErrNotFound.
func (s *Service) AddScope(ctx context.Context, id, scope string) error {
	if uuid.Validate(id) != nil {
		return fmt.Errorf("%w: token %q", tokens.ErrNotFound, id)
	}

	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var owner string

		// FOR UPDATE: two scopes added at once must not both pass a
		// GrantSetChecker bound that only one of them fits under.
		err := tx.QueryRow(ctx, `SELECT owner FROM `+table+`
			WHERE id = $1 AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > $2)
			FOR UPDATE`, id, s.now()).Scan(&owner)
		if errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("%w: token %q", tokens.ErrNotFound, id)
		}

		if err != nil {
			return fmt.Errorf("loading a token: %w", err)
		}

		var granted []string
		if err := tx.QueryRow(ctx, `SELECT coalesce(array_agg(scope ORDER BY scope), '{}')
			FROM mcp_token_scopes WHERE token_id = $1`, id).Scan(&granted); err != nil {
			return fmt.Errorf("loading token scopes: %w", err)
		}

		if slices.Contains(granted, scope) {
			return nil
		}

		if err := s.checkGrant(ctx, owner, scope); err != nil {
			return err
		}

		all := append(slices.Clone(granted), scope)
		slices.Sort(all)

		if err := s.checkGrantSet(ctx, owner, all); err != nil {
			return err
		}

		if _, err := tx.Exec(ctx, `INSERT INTO mcp_token_scopes (token_id, scope) VALUES ($1, $2)`, id, scope); err != nil {
			return fmt.Errorf("storing a token's scope: %w", err)
		}

		return nil
	})
}

// List returns the active tokens of owner with their granted scopes, newest
// first.
func (s *Service) List(ctx context.Context, owner string) ([]Token, error) {
	list, err := tokendb.List(ctx, s.pool, table, owner)
	if err != nil {
		return nil, err
	}

	ids := make([]string, len(list))
	for i, t := range list {
		ids[i] = t.ID
	}

	scopes, err := s.scopesOf(ctx, ids)
	if err != nil {
		return nil, err
	}

	out := make([]Token, len(list))
	for i, t := range list {
		out[i] = Token{Token: t, Scopes: scopes[t.ID]}
	}

	return out, nil
}

func (s *Service) scopesOf(ctx context.Context, ids []string) (map[string][]string, error) {
	out := make(map[string][]string, len(ids))
	if len(ids) == 0 {
		return out, nil
	}

	rows, err := s.pool.Query(ctx, `SELECT token_id::text, scope FROM mcp_token_scopes
		WHERE token_id = ANY($1::uuid[]) ORDER BY scope`, ids)
	if err != nil {
		return nil, fmt.Errorf("loading token scopes: %w", err)
	}
	defer rows.Close()

	for rows.Next() {
		var id, scope string
		if err := rows.Scan(&id, &scope); err != nil {
			return nil, fmt.Errorf("loading token scopes: %w", err)
		}

		out[id] = append(out[id], scope)
	}

	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("loading token scopes: %w", err)
	}

	return out, nil
}

// Revoke revokes the token id of owner. Another owner's token is
// tokens.ErrNotFound.
func (s *Service) Revoke(ctx context.Context, owner, id string) error {
	return tokendb.Revoke(ctx, s.pool, table, owner, id)
}

// Authenticate returns the active, unexpired token raw with the scopes its
// owner holds now. Failures wrap tokens.ErrUnauthenticated unless the
// database or the Authorizer failed.
func (s *Service) Authenticate(ctx context.Context, raw string) (Token, error) {
	if !tokens.HasKind(raw, s.service, tokens.KindMCP) {
		return Token{}, fmt.Errorf("%w: not an MCP token of %s", tokens.ErrUnauthenticated, s.service)
	}

	t, err := tokendb.ByHash(ctx, s.pool, table, tokens.Hash(raw))
	if err != nil {
		return Token{}, err
	}

	now := s.now()
	if t.Expired(now) {
		return Token{}, fmt.Errorf("%w: token %s has expired", tokens.ErrUnauthenticated, t.ID)
	}

	granted, err := s.scopesOf(ctx, []string{t.ID})
	if err != nil {
		return Token{}, err
	}

	held, err := s.auth.Held(ctx, t.Owner, granted[t.ID])
	if err != nil {
		return Token{}, fmt.Errorf("checking the owner's rights: %w", err)
	}

	// Never more than granted, whatever the Authorizer returns.
	held = slices.DeleteFunc(slices.Clone(held), func(sc string) bool { return !slices.Contains(granted[t.ID], sc) })

	if err := tokendb.Touch(ctx, s.pool, table, t.ID, now, usageInterval); err != nil && !errors.Is(err, context.Canceled) {
		s.log.WarnContext(ctx, "recording an MCP token's use failed", "token", t.ID, "error", err)
	}

	return Token{Token: t, Scopes: held}, nil
}
