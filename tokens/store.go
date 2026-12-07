package tokens

import (
	"context"
	"database/sql"
	"embed"
	"fmt"
	"io/fs"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
	"github.com/pressly/goose/v3/lock"
)

//go:embed migrations/*.sql
var migrations embed.FS

// VersionTable is where goose records the kit's migrations, apart from the
// service's own, so their version numbers never collide.
const VersionTable = "tmd_kit_tokens_goose_db_version"

// migrationLockID is the advisory lock the kit's migrations hold, apart
// from goose's default that the service's own migrations use.
const migrationLockID = 0x746d645f6b6974 // "tmd_kit"

// Migrate creates or updates the token tables in the database of pool. Run
// it on every startup after the service's own migrations, which drop the
// service's older token tables first (see the package doc). Instances
// starting together apply the migrations one after the other.
func Migrate(ctx context.Context, pool *pgxpool.Pool) error {
	db := stdlib.OpenDBFromPool(pool)
	defer func() { _ = db.Close() }()

	return migrate(ctx, db)
}

func migrate(ctx context.Context, db *sql.DB) error {
	locker, err := lock.NewPostgresSessionLocker(lock.WithLockID(migrationLockID))
	if err != nil {
		return fmt.Errorf("tokens: creating the migration locker: %w", err)
	}

	sub, err := fs.Sub(migrations, "migrations")
	if err != nil {
		return fmt.Errorf("tokens: migrations: %w", err)
	}

	p, err := goose.NewProvider(goose.DialectPostgres, db, sub,
		goose.WithTableName(VersionTable), goose.WithSessionLocker(locker), goose.WithDisableGlobalRegistry(true))
	if err != nil {
		return fmt.Errorf("tokens: creating the migration provider: %w", err)
	}

	if _, err := p.Up(ctx); err != nil {
		return fmt.Errorf("tokens: applying migrations: %w", err)
	}

	return nil
}

// Store revokes tokens of both kinds.
type Store struct {
	pool *pgxpool.Pool
}

// NewStore returns a Store on pool.
func NewStore(pool *pgxpool.Pool) *Store {
	return &Store{pool: pool}
}

// RevokeOwner revokes every active static API and MCP token of owner and
// returns how many. Revoking again changes nothing, so a redelivered
// userbus event is harmless.
func (s *Store) RevokeOwner(ctx context.Context, owner string) (int64, error) {
	var n int64

	err := s.pool.QueryRow(ctx, `
		WITH a AS (UPDATE api_tokens SET revoked_at = now() WHERE owner = $1 AND revoked_at IS NULL RETURNING 1),
		     m AS (UPDATE mcp_tokens SET revoked_at = now() WHERE owner = $1 AND revoked_at IS NULL RETURNING 1)
		SELECT (SELECT count(*) FROM a) + (SELECT count(*) FROM m)`, owner).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("revoking the tokens of %s: %w", owner, err)
	}

	return n, nil
}
