package replica

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// maxResponseBytes ends a response after the envelope that reaches it.
const maxResponseBytes = 8 << 20

// Status returns how far this instance is.
func (s *Store) Status(ctx context.Context) (Status, error) {
	st, err := readState(ctx, s.pool)
	if err != nil {
		return Status{}, err
	}

	out := Status{Service: s.service, Role: st.role, Schema: st.schema, Epoch: st.epoch, Position: st.position}

	switch {
	case st.role == RoleSource:
		out.SyncedAt = time.Now().UTC()
	case st.syncedAt != nil:
		out.SyncedAt = st.syncedAt.UTC()
	}

	return out, nil
}

// batches returns the batches of epoch after position, none when there are
// none yet, and ErrGone when they are not here (any more).
func (s *Store) batches(ctx context.Context, epoch string, after int64) ([]Envelope, error) {
	var out []Envelope

	err := pgx.BeginTxFunc(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		st, err := readState(ctx, tx)
		if err != nil {
			return err
		}

		if epoch != st.epoch || after > st.position {
			return ErrGone
		}

		var first *int64
		if err := tx.QueryRow(ctx, `SELECT min(position) FROM replica_batches WHERE position > $1`, after).Scan(&first); err != nil {
			return fmt.Errorf("looking for batches: %w", err)
		}

		if after < st.position && (first == nil || *first != after+1) {
			return ErrGone
		}

		out, err = collectEnvelopes(tx.Query(ctx, `
			SELECT payload, signature FROM replica_batches WHERE position > $1 ORDER BY position`, after))

		return err
	})
	if err != nil {
		return nil, fmt.Errorf("replica: reading batches: %w", err)
	}

	return out, nil
}

// snapshotChunks returns the chunks after index of the snapshot id, or of
// the newest one when id is empty, and ErrGone without such a snapshot.
func (s *Store) snapshotChunks(ctx context.Context, id string, after int64) ([]Envelope, error) {
	// A cache may have deleted the batches that follow its snapshot; then
	// the snapshot leads nowhere.
	err := s.pool.QueryRow(ctx, `
		SELECT s.id::text FROM replica_snapshots s, replica_state st
		WHERE s.is_complete AND ($1 = '' OR s.id::text = $1)
			AND (s.position = st.position OR EXISTS (SELECT FROM replica_batches b WHERE b.position = s.position + 1))
		ORDER BY s.created_at DESC LIMIT 1`, id).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrGone
	}

	if err != nil {
		return nil, fmt.Errorf("replica: looking for a snapshot: %w", err)
	}

	out, err := collectEnvelopes(s.pool.Query(ctx, `
		SELECT payload, signature FROM replica_snapshot_chunks WHERE snapshot_id = $1::uuid AND index > $2 ORDER BY index`, id, after))
	if err != nil {
		return nil, fmt.Errorf("replica: reading a snapshot: %w", err)
	}

	if len(out) == 0 {
		return nil, ErrGone
	}

	return out, nil
}

func collectEnvelopes(rows pgx.Rows, err error) ([]Envelope, error) {
	if err != nil {
		return nil, err
	}

	defer rows.Close()

	out := []Envelope{}

	for size := 0; size < maxResponseBytes && rows.Next(); {
		var e Envelope
		if err := rows.Scan(&e.Payload, &e.Signature); err != nil {
			return nil, err
		}

		out = append(out, e)
		size += len(e.Payload)
	}

	rows.Close()

	return out, rows.Err()
}
