package replica

import (
	"context"
	"crypto/rsa"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// The defaults of SourceOptions.
const (
	DefaultInterval      = 500 * time.Millisecond
	DefaultRetention     = 30 * 24 * time.Hour
	DefaultSnapshotEvery = 7 * 24 * time.Hour
)

const (
	// maxBatchChanges and maxBatchBytes bound a batch, unless a single row
	// is larger.
	maxBatchChanges = 500
	maxBatchBytes   = 1 << 20
	// keptSnapshots leaves the one before for caches still loading it.
	keptSnapshots = 2
	// maintenanceEvery is how often snapshots and retention are checked.
	maintenanceEvery = 10 * time.Minute
)

// SourceOptions configures a Source.
type SourceOptions struct {
	// Key signs the log (serverkey).
	Key *rsa.PrivateKey
	// Interval is how often new changes are put into the log.
	Interval time.Duration
	// Retention is how long batches are kept: a cache offline for longer
	// loads a snapshot.
	Retention time.Duration
	// SnapshotEvery is how old the newest snapshot may get.
	SnapshotEvery time.Duration
	Log           *slog.Logger
}

// Source writes the log. Every replica of the service may run one: they take
// turns.
type Source struct {
	store *Store
	opts  SourceOptions
}

// NewSource returns a Source on the database of store.
func NewSource(store *Store, opts SourceOptions) (*Source, error) {
	if opts.Key == nil {
		return nil, errors.New("replica: a source needs a key")
	}

	if opts.Interval <= 0 {
		opts.Interval = DefaultInterval
	}

	if opts.Retention <= 0 {
		opts.Retention = DefaultRetention
	}

	if opts.SnapshotEvery <= 0 {
		opts.SnapshotEvery = DefaultSnapshotEvery
	}

	if opts.Log == nil {
		opts.Log = slog.Default()
	}

	return &Source{store: store, opts: opts}, nil
}

// Run writes the log, makes snapshots and applies the retention until ctx is
// done.
func (s *Source) Run(ctx context.Context) {
	done := make(chan struct{})

	// Apart, as a snapshot of a large database must not hold up the log.
	go func() {
		defer close(done)

		s.every(ctx, maintenanceEvery, "maintaining the replica log", s.Maintain)
	}()

	s.every(ctx, s.opts.Interval, "writing the replica log", s.Sequence)
	<-done
}

func (s *Source) every(ctx context.Context, interval time.Duration, what string, do func(context.Context) error) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		if err := do(ctx); err != nil && ctx.Err() == nil {
			s.opts.Log.ErrorContext(ctx, what, "error", err)
		}

		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// logState is the row of replica_state.
type logState struct {
	role       Role
	schema     string
	epoch      string
	position   int64
	hash       []byte
	pgSnapshot string
	syncedAt   *time.Time
}

func readState(ctx context.Context, q querier) (logState, error) {
	var st logState

	err := q.QueryRow(ctx, `
		SELECT role, schema, coalesce(epoch::text, ''), position, hash, pg_snapshot, synced_at FROM replica_state`).
		Scan(&st.role, &st.schema, &st.epoch, &st.position, &st.hash, &st.pgSnapshot, &st.syncedAt)
	if err != nil {
		return logState{}, fmt.Errorf("replica: reading the state: %w", err)
	}

	return st, nil
}

type querier interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// Sequence puts the changes committed since the last call into the log. It
// returns at once while another instance does.
func (s *Source) Sequence(ctx context.Context) error {
	err := pgx.BeginFunc(ctx, s.store.pool, func(tx pgx.Tx) error {
		var hasWork bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT FROM replica_pending)`).Scan(&hasWork); err != nil || !hasWork {
			return err
		}

		var locked bool
		if err := tx.QueryRow(ctx, `SELECT pg_try_advisory_xact_lock($1)`, stateLockID).Scan(&locked); err != nil || !locked {
			return err
		}

		st, err := readState(ctx, tx)
		if err != nil {
			return err
		}

		// One snapshot for all of drain's statements, so that it ends while
		// others keep writing. The order of the IDs is that of the changes
		// where it matters: a change that depends on another one waited for
		// its commit, so it has the greater ID and is not visible without it.
		var visible string
		if err := tx.QueryRow(ctx, `SELECT pg_current_snapshot()::text`).Scan(&visible); err != nil {
			return fmt.Errorf("reading the snapshot: %w", err)
		}

		return s.drain(ctx, tx, &st, visible)
	})
	if err != nil {
		return fmt.Errorf("replica: sequencing: %w", err)
	}

	return nil
}

// drain moves the pending changes in the pg_snapshot visible into batches.
func (s *Source) drain(ctx context.Context, tx pgx.Tx, st *logState, visible string) error {
	// Held back until it is known whether another batch follows.
	var held []change

	for {
		changes, err := takePending(ctx, tx, visible)
		if err != nil {
			return err
		}

		if len(changes) == 0 {
			break
		}

		for _, part := range split(changes) {
			if len(held) > 0 {
				if err := s.append(ctx, tx, st, held, false); err != nil {
					return err
				}
			}

			held = part
		}
	}

	if len(held) == 0 {
		return nil
	}

	if err := s.append(ctx, tx, st, held, true); err != nil {
		return err
	}

	if _, err := tx.Exec(ctx, `UPDATE replica_state SET position = $1, hash = $2`, st.position, st.hash); err != nil {
		return fmt.Errorf("writing the state: %w", err)
	}

	return nil
}

func takePending(ctx context.Context, tx pgx.Tx, visible string) ([]change, error) {
	rows, err := tx.Query(ctx, `
		WITH taken AS (
			DELETE FROM replica_pending WHERE id IN (
				SELECT id FROM replica_pending WHERE pg_visible_in_snapshot(tx, $1::text::pg_snapshot) ORDER BY id LIMIT $2)
			RETURNING id, table_name, op, tx, row)
		SELECT table_name, op, tx::text::numeric::bigint, row FROM taken ORDER BY id`, visible, maxBatchChanges)
	if err != nil {
		return nil, fmt.Errorf("taking the pending changes: %w", err)
	}

	changes, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (change, error) {
		var c change

		err := row.Scan(&c.Table, &c.Op, &c.TX, &c.Row)

		return c, err
	})
	if err != nil {
		return nil, fmt.Errorf("taking the pending changes: %w", err)
	}

	return changes, nil
}

// split cuts changes into parts of at most maxBatchBytes each.
func split(changes []change) [][]change {
	var out [][]change

	start, size := 0, 0

	for i := range changes {
		n := len(changes[i].Row)
		if i > start && size+n > maxBatchBytes {
			out = append(out, changes[start:i])
			start, size = i, 0
		}

		size += n
	}

	return append(out, changes[start:])
}

// append signs changes as the batch after st and advances st.
func (s *Source) append(ctx context.Context, tx pgx.Tx, st *logState, changes []change, final bool) error {
	e, err := seal(s.opts.Key, &payload{
		Version: payloadVersion, Kind: kindBatch, Service: s.store.service, Epoch: st.epoch, Schema: st.schema,
		Position: st.position + 1, Hash: st.hash, At: time.Now().UTC(), Final: final, Changes: changes,
	})
	if err != nil {
		return err
	}

	st.position++
	st.hash = payloadHash(e.Payload)

	return insertBatch(ctx, tx, st.position, e)
}

func insertBatch(ctx context.Context, tx pgx.Tx, position int64, e Envelope) error {
	_, err := tx.Exec(ctx, `INSERT INTO replica_batches (position, payload, signature) VALUES ($1, $2, $3)`, position, e.Payload, e.Signature)
	if err != nil {
		return fmt.Errorf("storing batch %d: %w", position, err)
	}

	return nil
}

// Maintain makes a snapshot when the newest is too old, and deletes the
// snapshots and batches no longer needed. It returns at once while another
// instance does.
func (s *Source) Maintain(ctx context.Context) error {
	conn, err := s.store.pool.Acquire(ctx)
	if err != nil {
		return fmt.Errorf("replica: maintenance: %w", err)
	}
	defer conn.Release()

	var locked bool
	if err := conn.QueryRow(ctx, `SELECT pg_try_advisory_lock($1)`, snapshotLockID).Scan(&locked); err != nil || !locked {
		return err
	}

	defer func() {
		// The lock belongs to the connection, which goes back to the pool.
		if _, err := conn.Exec(context.WithoutCancel(ctx), `SELECT pg_advisory_unlock($1)`, snapshotLockID); err != nil {
			_ = conn.Conn().Close(context.WithoutCancel(ctx))
		}
	}()

	var isFresh bool

	err = conn.QueryRow(ctx, `
		SELECT EXISTS (SELECT FROM replica_snapshots WHERE is_complete AND created_at > now() - $1 * interval '1 second')`,
		s.opts.SnapshotEvery.Seconds()).Scan(&isFresh)
	if err != nil {
		return fmt.Errorf("replica: looking for a snapshot: %w", err)
	}

	if !isFresh {
		if err := s.snapshot(ctx, conn.Conn()); err != nil {
			return err
		}
	}

	return s.prune(ctx)
}

// snapshot reads every replicated table at one moment. The chunks are
// written on other connections, each on its own, rather than in one
// transaction the size of the database.
func (s *Source) snapshot(ctx context.Context, conn *pgx.Conn) error {
	tx, err := conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return fmt.Errorf("replica: starting a snapshot: %w", err)
	}

	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()

	st, err := readState(ctx, tx)
	if err != nil {
		return err
	}

	// During a rolling update another instance may have set up a newer
	// schema, whose tables this one does not know.
	if st.schema != s.store.schema {
		return ErrSchema
	}

	var pgSnapshot string
	if err := tx.QueryRow(ctx, `SELECT pg_current_snapshot()::text`).Scan(&pgSnapshot); err != nil {
		return fmt.Errorf("replica: starting a snapshot: %w", err)
	}

	id, err := uuid.NewV7()
	if err != nil {
		return fmt.Errorf("replica: starting a snapshot: %w", err)
	}

	w := &snapshotWriter{source: s, header: payload{
		Version: payloadVersion, Kind: kindSnapshot, Service: s.store.service, Epoch: st.epoch, Schema: st.schema,
		Position: st.position, Hash: st.hash, At: time.Now().UTC(), SnapshotID: id.String(), PGSnapshot: pgSnapshot,
	}}

	// Remains of a snapshot that failed; nobody else is making one.
	if _, err := s.store.pool.Exec(ctx, `DELETE FROM replica_snapshots WHERE NOT is_complete`); err != nil {
		return fmt.Errorf("replica: starting a snapshot: %w", err)
	}

	if _, err := s.store.pool.Exec(ctx, `INSERT INTO replica_snapshots (id, position) VALUES ($1::uuid, $2)`, id.String(), st.position); err != nil {
		return fmt.Errorf("replica: starting a snapshot: %w", err)
	}

	for i := range s.store.tables {
		if err := w.table(ctx, tx, &s.store.tables[i]); err != nil {
			return fmt.Errorf("replica: snapshot of %s: %w", s.store.tables[i].Name, err)
		}
	}

	if err := w.flush(ctx, true); err != nil {
		return fmt.Errorf("replica: finishing a snapshot: %w", err)
	}

	// Setup may have started a new epoch meanwhile, which deleted this one.
	if _, err := s.store.pool.Exec(ctx, `UPDATE replica_snapshots SET is_complete = true WHERE id = $1::uuid`, id.String()); err != nil {
		return fmt.Errorf("replica: finishing a snapshot: %w", err)
	}

	s.opts.Log.InfoContext(ctx, "made a replica snapshot", "position", st.position, "chunks", w.header.Index)

	return nil
}

// snapshotWriter collects rows into chunks.
type snapshotWriter struct {
	source *Source
	header payload
	rows   []change
	size   int
}

func (w *snapshotWriter) table(ctx context.Context, tx pgx.Tx, t *tableInfo) error {
	query := "SELECT to_jsonb(t) FROM " + pgx.Identifier{t.Name}.Sanitize() + " t"

	var args []any

	if t.OmitColumn != "" {
		query += " WHERE (t." + pgx.Identifier{t.OmitColumn}.Sanitize() + "::text = ANY ($1)) IS NOT TRUE"

		args = append(args, t.OmitValues)
	}

	rows, err := tx.Query(ctx, query, args...)
	if err != nil {
		return err
	}
	defer rows.Close()

	for rows.Next() {
		c := change{Table: t.Name, Op: opUpsert}
		if err := rows.Scan(&c.Row); err != nil {
			return err
		}

		if len(w.rows) > 0 && (w.size+len(c.Row) > maxBatchBytes || len(w.rows) == maxBatchChanges) {
			if err := w.flush(ctx, false); err != nil {
				return err
			}
		}

		w.rows = append(w.rows, c)
		w.size += len(c.Row)
	}

	return rows.Err()
}

func (w *snapshotWriter) flush(ctx context.Context, final bool) error {
	w.header.Index++
	w.header.Final = final
	w.header.Changes = w.rows

	e, err := seal(w.source.opts.Key, &w.header)
	if err != nil {
		return err
	}

	w.rows, w.size = nil, 0

	return insertChunk(ctx, w.source.store, w.header.SnapshotID, w.header.Index, e)
}

func insertChunk(ctx context.Context, s *Store, id string, index int64, e Envelope) error {
	_, err := s.pool.Exec(ctx, `
		INSERT INTO replica_snapshot_chunks (snapshot_id, index, payload, signature) VALUES ($1::uuid, $2, $3, $4)`,
		id, index, e.Payload, e.Signature)
	if err != nil {
		return fmt.Errorf("storing snapshot chunk %d: %w", index, err)
	}

	return nil
}

func (s *Source) prune(ctx context.Context) error {
	_, err := s.store.pool.Exec(ctx, `
		DELETE FROM replica_snapshots WHERE is_complete AND id NOT IN (
			SELECT id FROM replica_snapshots WHERE is_complete ORDER BY created_at DESC LIMIT $1)`, keptSnapshots)
	if err != nil {
		return fmt.Errorf("replica: deleting old snapshots: %w", err)
	}

	// The batches after a snapshot stay: whoever loads it needs them.
	_, err = s.store.pool.Exec(ctx, `
		DELETE FROM replica_batches WHERE created_at < now() - $1 * interval '1 second'
			AND position <= (SELECT min(position) FROM replica_snapshots WHERE is_complete)`, s.opts.Retention.Seconds())
	if err != nil {
		return fmt.Errorf("replica: deleting old batches: %w", err)
	}

	return nil
}
