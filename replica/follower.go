package replica

import (
	"cmp"
	"context"
	"crypto/rsa"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
)

const (
	// pollWait is how long a request for new batches may wait for one.
	pollWait = 25 * time.Second
	// peerTimeout bounds asking a peer how far it is.
	peerTimeout = 3 * time.Second
	// retryFirst and retryLast bound the pause after a failed sync.
	retryFirst = time.Second
	retryLast  = 15 * time.Second
	// pruneEvery is how often a cache applies its retention.
	pruneEvery = time.Hour
)

// Remote is another instance of the service.
type Remote interface {
	Status(ctx context.Context) (Status, error)
	// Batches returns the batches of epoch after position. Without any it
	// waits up to wait for one. ErrGone: the remote cannot continue there.
	Batches(ctx context.Context, epoch string, after int64, wait time.Duration) ([]Envelope, error)
	// SnapshotChunks returns chunks after index of the snapshot id, or of
	// the newest when id is empty.
	SnapshotChunks(ctx context.Context, id string, after int64) ([]Envelope, error)
}

// Remotes are the instances a cache may get data from.
type Remotes struct {
	Source Remote
	// Peers are other caches, by a name for the log.
	Peers map[string]Remote
}

// FollowerOptions configures a Follower.
type FollowerOptions struct {
	// SourceKey is the public key the source signs with (ParsePublicKey). It
	// must come from the cache's own configuration, not from replicated
	// data.
	SourceKey *rsa.PublicKey
	// Remotes is asked before every sync, so it can read a replicated list
	// of instances.
	Remotes func(ctx context.Context) (Remotes, error)
	// OnApplied runs in the transaction that applied changes, with the
	// sorted names of the changed tables: triggers did not run, so this is
	// where to notify the service's listeners.
	OnApplied func(ctx context.Context, tx pgx.Tx, tables []string) error
	// OnCommitted is OnApplied after the commit, for a service that keeps
	// data in memory. The next sync waits for it.
	OnCommitted func(ctx context.Context, tables []string)
	// Retention is how long batches are kept for peers; 0 is
	// DefaultRetention.
	Retention time.Duration
	Log       *slog.Logger
}

// Follower keeps a cache in sync. Run one per cache.
type Follower struct {
	store   *Store
	opts    FollowerOptions
	applier *applier
}

// NewFollower returns a Follower on the database of store.
func NewFollower(store *Store, opts FollowerOptions) (*Follower, error) {
	if opts.SourceKey == nil || opts.Remotes == nil {
		return nil, errors.New("replica: a follower needs the source's key and remotes")
	}

	if opts.Retention <= 0 {
		opts.Retention = DefaultRetention
	}

	if opts.Log == nil {
		opts.Log = slog.Default()
	}

	return &Follower{store: store, opts: opts, applier: newApplier(store.tables)}, nil
}

// Run syncs until ctx is done.
func (f *Follower) Run(ctx context.Context) {
	var pruned time.Time

	delay := retryFirst

	for ctx.Err() == nil {
		err := f.Sync(ctx, pollWait)

		if time.Since(pruned) > pruneEvery {
			pruned = time.Now()

			if err := f.prune(ctx); err != nil && ctx.Err() == nil {
				f.opts.Log.ErrorContext(ctx, "deleting old replica batches", "error", err)
			}
		}

		if err == nil {
			delay = retryFirst
			continue
		}

		if ctx.Err() != nil {
			return
		}

		f.opts.Log.WarnContext(ctx, "syncing the replica", "error", err, "retry_in", delay)

		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}

		delay = min(delay*2, retryLast)
	}
}

// Sync gets what is missing from the source, waiting up to wait for a new
// batch when there is none. When that fails it gets what it can from the
// peers instead, and returns nil if one of them was ahead.
func (f *Follower) Sync(ctx context.Context, wait time.Duration) error {
	remotes, err := f.opts.Remotes(ctx)
	if err != nil {
		return fmt.Errorf("replica: listing the instances: %w", err)
	}

	sourceErr := errors.New("no source is configured")
	if remotes.Source != nil {
		sourceErr = f.pull(ctx, remotes.Source, true, wait)
	}

	if sourceErr == nil || ctx.Err() != nil {
		return sourceErr
	}

	for _, p := range f.peersAhead(ctx, remotes.Peers) {
		if err := f.pull(ctx, p.remote, false, 0); err != nil {
			f.opts.Log.WarnContext(ctx, "syncing the replica from a peer", "peer", p.name, "error", err)
			continue
		}

		f.opts.Log.InfoContext(ctx, "synced the replica from a peer", "peer", p.name, "source_error", sourceErr)

		return nil
	}

	return fmt.Errorf("replica: syncing from the source: %w", sourceErr)
}

type peer struct {
	name   string
	remote Remote
	status Status
}

// peersAhead returns the peers that claim to have more than this cache, the
// one with the most first.
func (f *Follower) peersAhead(ctx context.Context, peers map[string]Remote) []peer {
	own, err := f.store.Status(ctx)
	if err != nil {
		return nil
	}

	var (
		mu  sync.Mutex
		wg  sync.WaitGroup
		out []peer
	)

	for name, remote := range peers {
		wg.Go(func() {
			ctx, cancel := context.WithTimeout(ctx, peerTimeout)
			defer cancel()

			st, err := remote.Status(ctx)
			if err != nil || st.Schema != own.Schema || compareProgress(st, own) <= 0 {
				return
			}

			mu.Lock()
			defer mu.Unlock()

			out = append(out, peer{name: name, remote: remote, status: st})
		})
	}

	wg.Wait()
	slices.SortFunc(out, func(a, b peer) int { return compareProgress(b.status, a.status) })

	return out
}

// compareProgress orders by epoch, whose IDs grow with time, then position.
func compareProgress(a, b Status) int {
	return cmp.Or(cmp.Compare(a.Epoch, b.Epoch), cmp.Compare(a.Position, b.Position))
}

// pull brings the cache to where r is. Only the source may take it back, as
// after the restore of a backup: a peer could be replaying old data.
func (f *Follower) pull(ctx context.Context, r Remote, isSource bool, wait time.Duration) error {
	remote, err := r.Status(ctx)
	if err != nil {
		return fmt.Errorf("asking for the status: %w", err)
	}

	own, err := f.store.Status(ctx)
	if err != nil {
		return err
	}

	if remote.Schema != own.Schema {
		return ErrSchema
	}

	if remote.Epoch != own.Epoch || isSource && remote.Position < own.Position {
		if err := f.loadSnapshot(ctx, r, isSource); err != nil {
			return err
		}
	}

	if err := f.catchUp(ctx, r, isSource, remote.Position, 0); err != nil {
		return err
	}

	// Before waiting for the next change, which can take long: the cache is
	// complete now.
	if err := f.markSynced(ctx, isSource, remote); err != nil || wait <= 0 {
		return err
	}

	if err := f.catchUp(ctx, r, isSource, remote.Position, wait); err != nil {
		return err
	}

	return f.markSynced(ctx, isSource, remote)
}

// catchUp is follow, loading a snapshot where r cannot continue.
func (f *Follower) catchUp(ctx context.Context, r Remote, isSource bool, target int64, wait time.Duration) error {
	err := f.follow(ctx, r, target, wait)
	if errors.Is(err, ErrGone) || isSource && errors.Is(err, errDiverged) {
		if err = f.loadSnapshot(ctx, r, isSource); err == nil {
			err = f.follow(ctx, r, target, 0)
		}
	}

	return err
}

// follow applies the batches after the cache's position until it holds the
// one at target, or, already there, those that arrive within wait.
func (f *Follower) follow(ctx context.Context, r Remote, target int64, wait time.Duration) error {
	for {
		st, err := readState(ctx, f.store.pool)
		if err != nil {
			return err
		}

		if st.position >= target {
			if wait <= 0 {
				return nil
			}

			envelopes, err := r.Batches(ctx, st.epoch, st.position, wait)
			if err != nil || len(envelopes) == 0 {
				return err
			}

			return f.applyGroup(ctx, r, envelopes)
		}

		envelopes, err := r.Batches(ctx, st.epoch, st.position, 0)
		if err != nil {
			return err
		}

		if len(envelopes) == 0 {
			return fmt.Errorf("%w: no batch after %d", ErrGone, st.position)
		}

		if err := f.applyGroup(ctx, r, envelopes); err != nil {
			return err
		}
	}
}

// applyGroup applies envelopes, and those that follow until a final one, in
// one transaction.
func (f *Follower) applyGroup(ctx context.Context, r Remote, envelopes []Envelope) error {
	return f.inApplyTx(ctx, func(tx pgx.Tx, touched map[string]struct{}) error {
		st, err := readState(ctx, tx)
		if err != nil {
			return err
		}

		skip, err := parseTXSnapshot(st.pgSnapshot)
		if err != nil {
			return err
		}

		for {
			isFinal := false

			for _, e := range envelopes {
				p, err := f.openBatch(e, &st)
				if err != nil {
					return err
				}

				if err := f.applier.apply(ctx, tx, p.Changes, skip, touched); err != nil {
					return fmt.Errorf("batch %d: %w", p.Position, err)
				}

				if err := insertBatch(ctx, tx, p.Position, e); err != nil {
					return err
				}

				st.position, st.hash, isFinal = p.Position, payloadHash(e.Payload), p.Final
			}

			if isFinal {
				break
			}

			if envelopes, err = r.Batches(ctx, st.epoch, st.position, 0); err != nil {
				return err
			}

			if len(envelopes) == 0 {
				return fmt.Errorf("%w: the group of batch %d has no end", ErrInvalid, st.position)
			}
		}

		if _, err := tx.Exec(ctx, `UPDATE replica_state SET position = $1, hash = $2`, st.position, st.hash); err != nil {
			return fmt.Errorf("writing the state: %w", err)
		}

		return nil
	})
}

// openBatch verifies that e is the batch after st.
func (f *Follower) openBatch(e Envelope, st *logState) (*payload, error) {
	p, err := e.open(f.opts.SourceKey, kindBatch, f.store.service)
	if err != nil {
		return nil, err
	}

	if p.Schema != st.schema {
		return nil, ErrSchema
	}

	if p.Epoch != st.epoch || p.Position != st.position+1 {
		return nil, fmt.Errorf("%w: got batch %d of epoch %s after %d of %s", ErrInvalid, p.Position, p.Epoch, st.position, st.epoch)
	}

	if !sameHash(p.Hash, st.hash) {
		return nil, errDiverged
	}

	return p, nil
}

// inApplyTx runs do in a transaction without triggers and commits it, telling
// OnApplied and OnCommitted which tables it touched.
func (f *Follower) inApplyTx(ctx context.Context, do func(tx pgx.Tx, touched map[string]struct{}) error) error {
	touched := map[string]struct{}{}

	err := pgx.BeginFunc(ctx, f.store.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, stateLockID); err != nil {
			return fmt.Errorf("locking: %w", err)
		}

		if err := disableTriggers(ctx, tx); err != nil {
			return err
		}

		if err := do(tx, touched); err != nil {
			return err
		}

		if len(touched) == 0 || f.opts.OnApplied == nil {
			return nil
		}

		if err := f.opts.OnApplied(ctx, tx, slices.Sorted(maps.Keys(touched))); err != nil {
			return fmt.Errorf("announcing the changes: %w", err)
		}

		return nil
	})
	if err == nil && len(touched) > 0 && f.opts.OnCommitted != nil {
		f.opts.OnCommitted(ctx, slices.Sorted(maps.Keys(touched)))
	}

	return err
}

// loadSnapshot replaces the data with the newest snapshot of r. The chunks
// are stored as they arrive, so an interrupted download continues.
func (f *Follower) loadSnapshot(ctx context.Context, r Remote, isSource bool) error {
	id, index, isDone, err := f.unfinishedSnapshot(ctx)
	if err != nil {
		return err
	}

	for !isDone {
		envelopes, err := r.SnapshotChunks(ctx, id, index)
		if errors.Is(err, ErrGone) && id != "" {
			// The remote has a newer one, or never had this one.
			id, index = "", 0
			continue
		}

		if err != nil {
			return fmt.Errorf("loading a snapshot: %w", err)
		}

		if len(envelopes) == 0 {
			return fmt.Errorf("%w: a snapshot without an end", ErrInvalid)
		}

		for _, e := range envelopes {
			p, err := f.storeChunk(ctx, e, id, index, isSource)
			if err != nil {
				return err
			}

			id, index, isDone = p.SnapshotID, p.Index, p.Final
		}
	}

	return f.applySnapshot(ctx, id, isSource)
}

// storeChunk verifies that e is the chunk after index of the snapshot id, or
// the first of any without one, and stores it.
func (f *Follower) storeChunk(ctx context.Context, e Envelope, id string, index int64, isSource bool) (*payload, error) {
	p, err := f.openChunk(e)
	if err != nil {
		return nil, err
	}

	if p.Index != index+1 || id != "" && p.SnapshotID != id {
		return nil, fmt.Errorf("%w: got chunk %d of snapshot %s after %d of %s", ErrInvalid, p.Index, p.SnapshotID, index, id)
	}

	if index == 0 {
		if err := f.beginSnapshot(ctx, p, isSource); err != nil {
			return nil, err
		}
	}

	return p, insertChunk(ctx, f.store, p.SnapshotID, p.Index, e)
}

func (f *Follower) openChunk(e Envelope) (*payload, error) {
	p, err := e.open(f.opts.SourceKey, kindSnapshot, f.store.service)
	if err != nil {
		return nil, err
	}

	if p.Schema != f.store.schema {
		return nil, ErrSchema
	}

	return p, nil
}

// unfinishedSnapshot returns the snapshot being loaded and its last stored
// chunk, or an empty ID.
func (f *Follower) unfinishedSnapshot(ctx context.Context) (id string, index int64, isDone bool, err error) {
	var last Envelope

	err = f.store.pool.QueryRow(ctx, `
		SELECT s.id::text, c.index, c.payload, c.signature
		FROM replica_snapshots s JOIN replica_snapshot_chunks c ON c.snapshot_id = s.id
		WHERE NOT s.is_complete ORDER BY s.created_at DESC, c.index DESC LIMIT 1`).
		Scan(&id, &index, &last.Payload, &last.Signature)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", 0, false, nil
	}

	if err != nil {
		return "", 0, false, fmt.Errorf("replica: looking for an unfinished snapshot: %w", err)
	}

	p, err := f.openChunk(last)
	if err != nil {
		return "", 0, false, err
	}

	return id, index, p.Final, nil
}

// beginSnapshot checks that the snapshot of p may replace the data and makes
// room for its chunks.
func (f *Follower) beginSnapshot(ctx context.Context, p *payload, isSource bool) error {
	if err := f.checkSnapshot(ctx, f.store.pool, p, isSource); err != nil {
		return err
	}

	err := pgx.BeginFunc(ctx, f.store.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `DELETE FROM replica_snapshots WHERE NOT is_complete OR id = $1::uuid`, p.SnapshotID); err != nil {
			return err
		}

		_, err := tx.Exec(ctx, `INSERT INTO replica_snapshots (id, position) VALUES ($1::uuid, $2)`, p.SnapshotID, p.Position)

		return err
	})
	if err != nil {
		return fmt.Errorf("replica: storing a snapshot: %w", err)
	}

	return nil
}

// checkSnapshot refuses a snapshot from a peer that is not ahead.
func (f *Follower) checkSnapshot(ctx context.Context, q querier, p *payload, isSource bool) error {
	st, err := readState(ctx, q)
	if err != nil {
		return err
	}

	ahead := compareProgress(Status{Epoch: p.Epoch, Position: p.Position}, Status{Epoch: st.epoch, Position: st.position})
	if !isSource && ahead <= 0 {
		return fmt.Errorf("%w: the snapshot of a peer is older than the data", ErrGone)
	}

	return nil
}

func (f *Follower) applySnapshot(ctx context.Context, id string, isSource bool) error {
	err := f.inApplyTx(ctx, func(tx pgx.Tx, touched map[string]struct{}) error {
		if err := f.applier.clear(ctx, tx); err != nil {
			return err
		}

		for index := int64(1); ; index++ {
			var e Envelope

			err := tx.QueryRow(ctx, `
				SELECT payload, signature FROM replica_snapshot_chunks WHERE snapshot_id = $1::uuid AND index = $2`, id, index).
				Scan(&e.Payload, &e.Signature)
			if err != nil {
				return fmt.Errorf("reading chunk %d: %w", index, err)
			}

			p, err := f.openChunk(e)
			if err != nil {
				return err
			}

			if index == 1 {
				if err := f.checkSnapshot(ctx, tx, p, isSource); err != nil {
					return err
				}
			}

			if err := f.applier.apply(ctx, tx, p.Changes, txSnapshot{}, touched); err != nil {
				return fmt.Errorf("chunk %d: %w", index, err)
			}

			if p.Final {
				break
			}
		}

		// A table that is empty now changed as well.
		for name := range f.applier.tables {
			touched[name] = struct{}{}
		}

		return f.adoptSnapshot(ctx, tx, id)
	})
	if err != nil {
		return fmt.Errorf("replica: applying a snapshot: %w", err)
	}

	return nil
}

// adoptSnapshot makes the log of the cache continue after the snapshot id.
func (f *Follower) adoptSnapshot(ctx context.Context, tx pgx.Tx, id string) error {
	var e Envelope

	err := tx.QueryRow(ctx, `
		SELECT payload, signature FROM replica_snapshot_chunks WHERE snapshot_id = $1::uuid AND index = 1`, id).
		Scan(&e.Payload, &e.Signature)
	if err != nil {
		return fmt.Errorf("reading the snapshot: %w", err)
	}

	p, err := f.openChunk(e)
	if err != nil {
		return err
	}

	if _, err := tx.Exec(ctx, `
		UPDATE replica_state SET epoch = $1::uuid, position = $2, hash = $3, pg_snapshot = $4`,
		p.Epoch, p.Position, p.Hash, p.PGSnapshot); err != nil {
		return fmt.Errorf("writing the state: %w", err)
	}

	if _, err := tx.Exec(ctx, `DELETE FROM replica_batches`); err != nil {
		return fmt.Errorf("deleting the old log: %w", err)
	}

	if _, err := tx.Exec(ctx, `DELETE FROM replica_snapshots WHERE id <> $1::uuid`, id); err != nil {
		return fmt.Errorf("deleting old snapshots: %w", err)
	}

	if _, err := tx.Exec(ctx, `UPDATE replica_snapshots SET is_complete = true WHERE id = $1::uuid`, id); err != nil {
		return fmt.Errorf("finishing the snapshot: %w", err)
	}

	return nil
}

// markSynced records how current the data is: as of now after the source,
// as of the peer's own last sync after a peer.
func (f *Follower) markSynced(ctx context.Context, isSource bool, remote Status) error {
	at := time.Now()
	if !isSource && remote.SyncedAt.Before(at) {
		at = remote.SyncedAt
	}

	if at.IsZero() {
		return nil
	}

	if _, err := f.store.pool.Exec(ctx, `UPDATE replica_state SET synced_at = greatest(synced_at, $1)`, at); err != nil {
		return fmt.Errorf("replica: writing the time of the sync: %w", err)
	}

	return nil
}

func (f *Follower) prune(ctx context.Context) error {
	_, err := f.store.pool.Exec(ctx, `
		DELETE FROM replica_batches WHERE created_at < now() - $1 * interval '1 second'
			AND position < (SELECT position FROM replica_state)`, f.opts.Retention.Seconds())
	if err != nil {
		return fmt.Errorf("replica: deleting old batches: %w", err)
	}

	return nil
}
