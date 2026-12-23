package replica

import (
	"context"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
	"github.com/pressly/goose/v3/lock"
)

//go:embed migrations/*.sql
var migrations embed.FS

// VersionTable is where goose records this package's migrations.
const VersionTable = "tmd_kit_replica_goose_db_version"

// Advisory locks: one for the migrations, one for everything that writes the
// log or its state, one for making a snapshot.
const (
	migrationLockID = 0x746d645f72706c // "tmd_rpl"
	stateLockID     = migrationLockID + 1
	snapshotLockID  = migrationLockID + 2
)

const (
	captureTrigger  = "replica_capture_row"
	truncateTrigger = "replica_capture_truncate"
)

// ownTables are this package's tables, which Tables need not list.
var ownTables = []string{
	"replica_state", "replica_pending", "replica_batches", "replica_snapshots", "replica_snapshot_chunks", VersionTable,
}

// OwnTables returns the names of the tables Setup creates, for a service that
// checks its schema.
func OwnTables() []string { return slices.Clone(ownTables) }

// SetupOptions configures Setup.
type SetupOptions struct {
	// Service is the short name of the service, e.g. "api".
	Service string
	Role    Role
	// Schema names the version of the service's schema, e.g. its latest
	// migration. Source and caches only exchange data at the same one.
	Schema string
	Tables Tables
}

// tableInfo is a replicated table as the database has it.
type tableInfo struct {
	Table

	columns []column
	key     []string
}

type column struct {
	name string
	// isGenerated columns are computed, isIdentity ones (GENERATED ALWAYS)
	// can be inserted but not updated.
	isGenerated, isIdentity bool
}

// captureConfig is the argument of the trigger function replica_capture.
type captureConfig struct {
	Key        []string `json:"key"`
	OmitColumn string   `json:"omit_column,omitempty"`
	OmitValues []string `json:"omit_values,omitempty"`
}

// Setup prepares the database of pool for its role. Run it on every startup
// after the service's migrations and before anything writes. It fails when
// opts.Tables does not name every table of the service.
//
// On a source, a changed schema or table list starts a new epoch, after
// which every cache loads a snapshot. On a cache it drops the position, so
// the next sync loads one; the data stays readable until then.
//
// The database role of a cache needs, once, as a superuser:
//
//	GRANT SET ON PARAMETER session_replication_role TO <role>;
func Setup(ctx context.Context, pool *pgxpool.Pool, opts SetupOptions) (*Store, error) {
	if opts.Service == "" || opts.Schema == "" {
		return nil, errors.New("replica: service and schema must not be empty")
	}

	if opts.Role != RoleSource && opts.Role != RoleCache {
		return nil, fmt.Errorf("replica: unknown role %q", opts.Role)
	}

	if err := migrate(ctx, pool); err != nil {
		return nil, err
	}

	var (
		tables []tableInfo
		label  string
	)

	err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, stateLockID); err != nil {
			return fmt.Errorf("locking: %w", err)
		}

		if err := checkTables(ctx, tx, opts.Tables); err != nil {
			return err
		}

		var err error
		if tables, err = describeTables(ctx, tx, opts.Tables.Replicated); err != nil {
			return err
		}

		if label, err = schemaLabel(opts.Schema, tables); err != nil {
			return err
		}

		return install(ctx, tx, opts.Role, label, tables)
	})
	if err != nil {
		return nil, fmt.Errorf("replica: setup: %w", err)
	}

	return &Store{pool: pool, service: opts.Service, schema: label, tables: tables}, nil
}

// NewEpoch makes every cache load a new snapshot. A source needs it after
// its data was changed behind the triggers' back.
func (s *Store) NewEpoch(ctx context.Context) error {
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, stateLockID); err != nil {
			return err
		}

		var (
			role   Role
			schema string
		)
		if err := tx.QueryRow(ctx, `SELECT role, schema FROM replica_state`).Scan(&role, &schema); err != nil {
			return err
		}

		if role != RoleSource {
			return errors.New("only a source has epochs of its own")
		}

		return reset(ctx, tx, role, schema)
	})
	if err != nil {
		return fmt.Errorf("replica: starting an epoch: %w", err)
	}

	return nil
}

// Disable stops recording changes in a database that was set up as a source
// or cache, and empties the log. A service without a role calls it on every
// startup: triggers left behind would fill replica_pending, which nobody
// empties. It does nothing in a database that never had a role.
func Disable(ctx context.Context, pool *pgxpool.Pool) error {
	err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, stateLockID); err != nil {
			return err
		}

		var hasRole bool
		if err := tx.QueryRow(ctx, `SELECT to_regclass('replica_state') IS NOT NULL`).Scan(&hasRole); err != nil || !hasRole {
			return err
		}

		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT FROM replica_state)`).Scan(&hasRole); err != nil || !hasRole {
			return err
		}

		if err := dropTriggers(ctx, tx); err != nil {
			return err
		}

		return emptyLog(ctx, tx)
	})
	if err != nil {
		return fmt.Errorf("replica: disabling: %w", err)
	}

	return nil
}

func migrate(ctx context.Context, pool *pgxpool.Pool) error {
	db := stdlib.OpenDBFromPool(pool)
	defer func() { _ = db.Close() }()

	locker, err := lock.NewPostgresSessionLocker(lock.WithLockID(migrationLockID))
	if err != nil {
		return fmt.Errorf("replica: creating the migration locker: %w", err)
	}

	sub, err := fs.Sub(migrations, "migrations")
	if err != nil {
		return fmt.Errorf("replica: migrations: %w", err)
	}

	p, err := goose.NewProvider(goose.DialectPostgres, db, sub,
		goose.WithTableName(VersionTable), goose.WithSessionLocker(locker), goose.WithDisableGlobalRegistry(true))
	if err != nil {
		return fmt.Errorf("replica: creating the migration provider: %w", err)
	}

	if _, err := p.Up(ctx); err != nil {
		return fmt.Errorf("replica: applying migrations: %w", err)
	}

	return nil
}

// checkTables compares t with the tables there are.
func checkTables(ctx context.Context, tx pgx.Tx, t Tables) error {
	rows, err := tx.Query(ctx, `
		SELECT c.relname::text FROM pg_class c
		WHERE c.relnamespace = current_schema()::regnamespace AND c.relkind IN ('r', 'p') AND NOT c.relispartition
		ORDER BY 1`)
	if err != nil {
		return fmt.Errorf("listing tables: %w", err)
	}

	existing, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return fmt.Errorf("listing tables: %w", err)
	}

	listed := map[string]int{}
	for _, name := range t.Local {
		listed[name]++
	}

	for _, r := range t.Replicated {
		listed[r.Name]++
	}

	var problems []string

	for _, name := range existing {
		switch n := listed[name]; {
		case slices.Contains(ownTables, name):
		case n == 0:
			problems = append(problems, name+" is neither replicated nor local")
		case n > 1:
			problems = append(problems, name+" is listed twice")
		}

		delete(listed, name)
	}

	for name := range listed {
		problems = append(problems, name+" does not exist")
	}

	if len(problems) > 0 {
		slices.Sort(problems)
		return fmt.Errorf("tables: %s", strings.Join(problems, "; "))
	}

	return nil
}

func describeTables(ctx context.Context, tx pgx.Tx, replicated []Table) ([]tableInfo, error) {
	out := make([]tableInfo, 0, len(replicated))

	for _, t := range replicated {
		info := tableInfo{Table: t}

		rows, err := tx.Query(ctx, `
			SELECT a.attname::text, a.attgenerated <> '', a.attidentity = 'a', coalesce(a.attnum = ANY (i.indkey), false)
			FROM pg_attribute a LEFT JOIN pg_index i ON i.indrelid = a.attrelid AND i.indisprimary
			WHERE a.attrelid = to_regclass($1) AND a.attnum > 0 AND NOT a.attisdropped
			ORDER BY a.attname`, pgx.Identifier{t.Name}.Sanitize())
		if err != nil {
			return nil, fmt.Errorf("columns of %s: %w", t.Name, err)
		}

		var (
			c     column
			isKey bool
		)

		_, err = pgx.ForEachRow(rows, []any{&c.name, &c.isGenerated, &c.isIdentity, &isKey}, func() error {
			info.columns = append(info.columns, c)
			if isKey {
				info.key = append(info.key, c.name)
			}

			return nil
		})
		if err != nil {
			return nil, fmt.Errorf("columns of %s: %w", t.Name, err)
		}

		if len(info.key) == 0 {
			return nil, fmt.Errorf("%s has no primary key", t.Name)
		}

		hasOmitColumn := slices.ContainsFunc(info.columns, func(c column) bool { return c.name == t.OmitColumn })
		if (t.OmitColumn != "") != (len(t.OmitValues) > 0) || t.OmitColumn != "" && !hasOmitColumn {
			return nil, fmt.Errorf("%s: OmitColumn must be a column, with OmitValues", t.Name)
		}

		out = append(out, info)
	}

	return out, nil
}

// schemaLabel is version with a hash of the replicated tables, so instances
// that replicate different things do not exchange data either.
func schemaLabel(version string, tables []tableInfo) (string, error) {
	type entry struct {
		Name    string
		Columns []string
		Config  captureConfig
	}

	entries := make([]entry, 0, len(tables))

	for i := range tables {
		e := entry{Name: tables[i].Name, Config: tables[i].config()}
		for _, c := range tables[i].columns {
			e.Columns = append(e.Columns, c.name)
		}

		entries = append(entries, e)
	}

	slices.SortFunc(entries, func(a, b entry) int { return strings.Compare(a.Name, b.Name) })

	b, err := json.Marshal(entries)
	if err != nil {
		return "", fmt.Errorf("encoding the table list: %w", err)
	}

	sum := sha256.Sum256(b)

	return version + "-" + hex.EncodeToString(sum[:8]), nil
}

func (t *tableInfo) config() captureConfig {
	return captureConfig{Key: t.key, OmitColumn: t.OmitColumn, OmitValues: t.OmitValues}
}

// install brings triggers and state in line with newRole and label, if they
// are not yet.
func install(ctx context.Context, tx pgx.Tx, newRole Role, label string, tables []tableInfo) error {
	if newRole == RoleCache {
		if err := disableTriggers(ctx, tx); err != nil {
			return err
		}
	}

	var (
		role           Role
		schema, origin string
	)

	err := tx.QueryRow(ctx, `SELECT role, schema, origin FROM replica_state`).Scan(&role, &schema, &origin)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("reading the state: %w", err)
	}

	current, err := databaseOrigin(ctx, tx)
	if err != nil {
		return err
	}

	if role == newRole && schema == label && (role == RoleCache || origin == current) {
		return nil
	}

	if err := replaceTriggers(ctx, tx, newRole, tables); err != nil {
		return err
	}

	return reset(ctx, tx, newRole, label)
}

// replaceTriggers leaves only a source with triggers.
func replaceTriggers(ctx context.Context, tx pgx.Tx, role Role, tables []tableInfo) error {
	if err := dropTriggers(ctx, tx); err != nil {
		return err
	}

	if role != RoleSource {
		return nil
	}

	// CREATE TRIGGER waits for the transactions writing the table, so each
	// change is either recorded or in the epoch's first snapshot.
	for i := range tables {
		if err := createTriggers(ctx, tx, &tables[i]); err != nil {
			return err
		}
	}

	return nil
}

func dropTriggers(ctx context.Context, tx pgx.Tx) error {
	rows, err := tx.Query(ctx, `
		SELECT DISTINCT c.relname::text FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid
		WHERE t.tgname IN ($1, $2) AND c.relnamespace = current_schema()::regnamespace`, captureTrigger, truncateTrigger)
	if err != nil {
		return fmt.Errorf("listing triggers: %w", err)
	}

	names, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return fmt.Errorf("listing triggers: %w", err)
	}

	for _, name := range names {
		table := pgx.Identifier{name}.Sanitize()
		for _, trigger := range []string{captureTrigger, truncateTrigger} {
			if _, err := tx.Exec(ctx, "DROP TRIGGER IF EXISTS "+trigger+" ON "+table); err != nil {
				return fmt.Errorf("dropping a trigger of %s: %w", name, err)
			}
		}
	}

	return nil
}

func createTriggers(ctx context.Context, tx pgx.Tx, t *tableInfo) error {
	cfg, err := json.Marshal(t.config())
	if err != nil {
		return fmt.Errorf("encoding the trigger argument: %w", err)
	}

	table := pgx.Identifier{t.Name}.Sanitize()
	// DDL takes no parameters; the argument is a string literal.
	arg := "'" + strings.ReplaceAll(string(cfg), "'", "''") + "'"

	for _, stmt := range []string{
		"CREATE TRIGGER " + captureTrigger + " AFTER INSERT OR UPDATE OR DELETE ON " + table +
			" FOR EACH ROW EXECUTE FUNCTION replica_capture(" + arg + ")",
		"CREATE TRIGGER " + truncateTrigger + " AFTER TRUNCATE ON " + table +
			" FOR EACH STATEMENT EXECUTE FUNCTION replica_capture(" + arg + ")",
	} {
		if _, err := tx.Exec(ctx, stmt); err != nil {
			return fmt.Errorf("creating a trigger of %s: %w", t.Name, err)
		}
	}

	return nil
}

// reset empties the log: a new epoch on a source, no data yet on a cache.
func reset(ctx context.Context, tx pgx.Tx, role Role, schema string) error {
	var epoch *string

	if role == RoleSource {
		// Version 7: caches tell a newer epoch by its greater ID.
		id, err := uuid.NewV7()
		if err != nil {
			return fmt.Errorf("creating the epoch: %w", err)
		}

		s := id.String()
		epoch = &s
	}

	origin, err := databaseOrigin(ctx, tx)
	if err != nil {
		return err
	}

	if err := emptyLog(ctx, tx); err != nil {
		return err
	}

	_, err = tx.Exec(ctx, `INSERT INTO replica_state (role, schema, epoch, origin) VALUES ($1, $2, $3::uuid, $4)`,
		role, schema, epoch, origin)
	if err != nil {
		return fmt.Errorf("writing the state: %w", err)
	}

	return nil
}

func emptyLog(ctx context.Context, tx pgx.Tx) error {
	for _, stmt := range []string{
		`DELETE FROM replica_pending`, `DELETE FROM replica_batches`, `DELETE FROM replica_snapshots`, `DELETE FROM replica_state`,
	} {
		if _, err := tx.Exec(ctx, stmt); err != nil {
			return fmt.Errorf("emptying the log: %w", err)
		}
	}

	return nil
}

// databaseOrigin names the database cluster and the database.
func databaseOrigin(ctx context.Context, tx pgx.Tx) (string, error) {
	var origin string

	err := tx.QueryRow(ctx, `
		SELECT (SELECT system_identifier FROM pg_control_system())::text || '/' || oid::text
		FROM pg_database WHERE datname = current_database()`).Scan(&origin)
	if err != nil {
		return "", fmt.Errorf("identifying the database: %w", err)
	}

	return origin, nil
}

// disableTriggers makes the rest of tx write rows as they are: the source
// ran its triggers and checked its foreign keys already.
func disableTriggers(ctx context.Context, tx pgx.Tx) error {
	if _, err := tx.Exec(ctx, `SET LOCAL session_replication_role = replica`); err != nil {
		return fmt.Errorf("disabling triggers (does the role have SET on the parameter session_replication_role?): %w", err)
	}

	return nil
}
