package replica

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"
)

// applier writes changes to the replicated tables of a cache.
type applier struct {
	tables map[string]*tableSQL
}

type tableSQL struct {
	upsert, delete, truncate string
	columns, key             map[string]struct{}
}

func newApplier(tables []tableInfo) *applier {
	a := &applier{tables: make(map[string]*tableSQL, len(tables))}
	for i := range tables {
		a.tables[tables[i].Name] = newTableSQL(&tables[i])
	}

	return a
}

func quoted(name string) string { return pgx.Identifier{name}.Sanitize() }

func newTableSQL(t *tableInfo) *tableSQL {
	out := &tableSQL{columns: map[string]struct{}{}, key: map[string]struct{}{}}

	var key, inserted, updated []string

	for _, k := range t.key {
		out.key[k] = struct{}{}
		key = append(key, quoted(k))
	}

	for _, c := range t.columns {
		out.columns[c.name] = struct{}{}

		if c.isGenerated {
			continue
		}

		inserted = append(inserted, quoted(c.name))
		if !c.isIdentity && !slices.Contains(t.key, c.name) {
			updated = append(updated, quoted(c.name)+" = EXCLUDED."+quoted(c.name))
		}
	}

	name, columns, keys := quoted(t.Name), strings.Join(inserted, ", "), strings.Join(key, ", ")

	conflict := "NOTHING"
	if len(updated) > 0 {
		conflict = "UPDATE SET " + strings.Join(updated, ", ")
	}

	out.upsert = "INSERT INTO " + name + " (" + columns + ") OVERRIDING SYSTEM VALUE SELECT " + columns +
		" FROM jsonb_populate_record(NULL::" + name + ", $1::jsonb) ON CONFLICT (" + keys + ") DO " + conflict
	out.delete = "DELETE FROM " + name + " WHERE (" + keys + ") = (SELECT " + keys +
		" FROM jsonb_populate_record(NULL::" + name + ", $1::jsonb))"
	// Not TRUNCATE, which would lock out the readers.
	out.truncate = "DELETE FROM " + name

	return out
}

// apply makes changes in order, but not those of the transactions that skip
// sees. The transaction must have its triggers disabled.
func (a *applier) apply(ctx context.Context, tx pgx.Tx, changes []change, skip txSnapshot, touched map[string]struct{}) error {
	batch := &pgx.Batch{}

	for i := range changes {
		c := &changes[i]
		if skip.sees(c.TX) && c.TX != 0 {
			continue
		}

		t, ok := a.tables[c.Table]
		if !ok {
			return fmt.Errorf("%w: unknown table %q", ErrInvalid, c.Table)
		}

		switch c.Op {
		case opUpsert:
			if err := sameColumns(c.Row, t.columns); err != nil {
				return fmt.Errorf("%w: row of %s: %w", ErrInvalid, c.Table, err)
			}

			batch.Queue(t.upsert, string(c.Row))
		case opDelete:
			if err := sameColumns(c.Row, t.key); err != nil {
				return fmt.Errorf("%w: key of %s: %w", ErrInvalid, c.Table, err)
			}

			batch.Queue(t.delete, string(c.Row))
		case opTruncate:
			batch.Queue(t.truncate)
		default:
			return fmt.Errorf("%w: unknown operation %q", ErrInvalid, c.Op)
		}

		touched[c.Table] = struct{}{}
	}

	if batch.Len() == 0 {
		return nil
	}

	if err := tx.SendBatch(ctx, batch).Close(); err != nil {
		return fmt.Errorf("applying changes: %w", err)
	}

	return nil
}

// clear empties every replicated table.
func (a *applier) clear(ctx context.Context, tx pgx.Tx) error {
	for name, t := range a.tables {
		if _, err := tx.Exec(ctx, t.truncate); err != nil {
			return fmt.Errorf("emptying %s: %w", name, err)
		}
	}

	return nil
}

// sameColumns checks that row has exactly the columns want: PostgreSQL would
// ignore an unknown one and take a missing one for NULL.
func sameColumns(row json.RawMessage, want map[string]struct{}) error {
	var got map[string]json.RawMessage
	if err := json.Unmarshal(row, &got); err != nil {
		return err
	}

	for name := range got {
		if _, ok := want[name]; !ok {
			return fmt.Errorf("unknown column %q", name)
		}
	}

	if len(got) != len(want) {
		return fmt.Errorf("%d columns, want %d", len(got), len(want))
	}

	return nil
}
