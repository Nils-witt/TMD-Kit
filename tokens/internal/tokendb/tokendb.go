// Package tokendb is the SQL that api_tokens and mcp_tokens share: both have
// the same columns. The table names are constants of the calling package,
// never input.
package tokendb

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"nilswitt.dev/tmd-kit/tokens"
)

// Querier is a pool or a transaction.
type Querier interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// columns are what Token holds, in scan order.
const columns = "id, owner, owner_kind, name, hint, created_by, created_at, expires_at, last_used_at"

// NewID returns the ID of a new token: a UUIDv7, so IDs sort by creation.
func NewID() (string, error) {
	id, err := uuid.NewV7()
	if err != nil {
		return "", fmt.Errorf("token id: %w", err)
	}

	return id.String(), nil
}

// Insert stores t with the hash of its secret.
func Insert(ctx context.Context, q Querier, table string, t tokens.Token, hash []byte) error {
	_, err := q.Exec(ctx, `INSERT INTO `+table+` (`+columns+`, hash)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
		t.ID, t.Owner, t.OwnerKind, t.Name, t.Hint, t.CreatedBy, t.CreatedAt, t.ExpiresAt, t.LastUsedAt, hash)
	if err != nil {
		return fmt.Errorf("storing a token: %w", err)
	}

	return nil
}

// List returns the active (not revoked) tokens of owner, newest first.
// Expired ones are listed too, so their owner sees why they stopped.
func List(ctx context.Context, q Querier, table, owner string) ([]tokens.Token, error) {
	rows, err := q.Query(ctx, `SELECT `+columns+` FROM `+table+`
		WHERE owner = $1 AND revoked_at IS NULL ORDER BY created_at DESC, id DESC`, owner)
	if err != nil {
		return nil, fmt.Errorf("listing tokens: %w", err)
	}

	list, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (tokens.Token, error) { return scan(r) })
	if err != nil {
		return nil, fmt.Errorf("listing tokens: %w", err)
	}

	return list, nil
}

// Revoke revokes the active token id of owner; another owner's token, or
// one already revoked, is tokens.ErrNotFound.
func Revoke(ctx context.Context, q Querier, table, owner, id string) error {
	if uuid.Validate(id) != nil {
		return fmt.Errorf("%w: token %q", tokens.ErrNotFound, id)
	}

	tag, err := q.Exec(ctx, `UPDATE `+table+` SET revoked_at = now()
		WHERE id = $1 AND owner = $2 AND revoked_at IS NULL`, id, owner)
	if err != nil {
		return fmt.Errorf("revoking a token: %w", err)
	}

	if tag.RowsAffected() == 0 {
		return fmt.Errorf("%w: token %q", tokens.ErrNotFound, id)
	}

	return nil
}

// RevokeNamed revokes the active tokens of owner called name.
func RevokeNamed(ctx context.Context, q Querier, table, owner, name string) error {
	if _, err := q.Exec(ctx, `UPDATE `+table+` SET revoked_at = now()
		WHERE owner = $1 AND name = $2 AND revoked_at IS NULL`, owner, name); err != nil {
		return fmt.Errorf("revoking tokens: %w", err)
	}

	return nil
}

// ByHash returns the active token whose secret hashes to hash, or
// tokens.ErrUnauthenticated.
func ByHash(ctx context.Context, q Querier, table string, hash []byte) (tokens.Token, error) {
	t, err := scan(q.QueryRow(ctx, `SELECT `+columns+` FROM `+table+` WHERE hash = $1 AND revoked_at IS NULL`, hash))
	if errors.Is(err, pgx.ErrNoRows) {
		return tokens.Token{}, fmt.Errorf("%w: unknown or revoked token", tokens.ErrUnauthenticated)
	}

	if err != nil {
		return tokens.Token{}, fmt.Errorf("loading a token: %w", err)
	}

	return t, nil
}

// Touch records a use of the token id at now, unless one was recorded less
// than every ago: authenticating must not write on every request.
func Touch(ctx context.Context, q Querier, table, id string, now time.Time, every time.Duration) error {
	if _, err := q.Exec(ctx, `UPDATE `+table+` SET last_used_at = $2
		WHERE id = $1 AND (last_used_at IS NULL OR last_used_at <= $3)`, id, now, now.Add(-every)); err != nil {
		return fmt.Errorf("recording a token's use: %w", err)
	}

	return nil
}

func scan(r pgx.Row) (tokens.Token, error) {
	var t tokens.Token

	err := r.Scan(&t.ID, &t.Owner, &t.OwnerKind, &t.Name, &t.Hint, &t.CreatedBy, &t.CreatedAt, &t.ExpiresAt, &t.LastUsedAt)

	return t, err
}
