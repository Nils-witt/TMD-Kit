// Package replica keeps read-only copies of a service's database in sync:
// the caches of the stack that run in vehicles.
//
// One instance of a service, the source (the cloud), is the only writer. Its
// triggers record every change of the replicated tables, and Source orders
// the changes into a log of signed batches with consecutive positions. A
// cache applies the log in order with Follower, so a cache is always the
// source as it was at some position, and there are no conflicts to resolve.
// A cache that is new, or too far behind, loads a snapshot first.
//
// Caches keep the batches and the snapshot as the source signed them and
// serve them with the same Handler. So a cache that cannot reach the source
// gets what it misses from any other cache that is ahead of it, without
// having to trust it.
//
// Each batch holds the hash of the one before. A source restored from a
// backup continues the log differently; its caches notice and load a
// snapshot. An epoch names one log: a change of the schema or of the
// replicated tables starts a new one.
//
// A service calls Setup after its migrations, then runs a Source or a
// Follower, and mounts NewHandler.
//
// Rows travel as jsonb. The one value that does not survive is a JSON null
// in a json or jsonb column: it arrives as an SQL NULL.
package replica

import (
	"errors"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// Role is what an instance does with the log.
type Role string

// The roles.
const (
	RoleSource Role = "source"
	RoleCache  Role = "cache"
)

var (
	// ErrSchema marks a source whose schema or replicated tables differ:
	// one of the two instances must be updated first.
	ErrSchema = errors.New("replica: the instances have different schemas")
	// ErrInvalid marks data that the source did not sign, or not for this.
	ErrInvalid = errors.New("replica: invalid data")
	// ErrGone marks a position or snapshot an instance does not hold (any
	// more).
	ErrGone = errors.New("replica: no longer available")

	// errDiverged marks a batch that does not continue the log held.
	errDiverged = errors.New("replica: the logs have diverged")
)

// Table is a table the caches get.
type Table struct {
	Name string
	// OmitColumn and OmitValues keep the rows whose OmitColumn has one of
	// the values (as text) out of the log and the snapshots.
	OmitColumn string
	OmitValues []string
}

// Tables says for every table of the service whether caches get it. Setup
// refuses a table that is in neither list, so a new one cannot leak, or be
// missing, unnoticed.
type Tables struct {
	Replicated []Table
	// Local are the tables each instance has for itself.
	Local []string
}

// Status is how far an instance is.
type Status struct {
	Service string `json:"service"`
	Role    Role   `json:"role"`
	Schema  string `json:"schema"`
	// Epoch is empty for a cache without data.
	Epoch    string `json:"epoch"`
	Position int64  `json:"position"`
	// SyncedAt is when the instance last held everything the source had:
	// now for the source, zero for a cache without data.
	SyncedAt time.Time `json:"synced_at"`
}

// Store reads the log and its state in a service's database. Setup returns
// it.
type Store struct {
	pool    *pgxpool.Pool
	service string
	// schema is the label of the schema this binary knows.
	schema string
	tables []tableInfo
}
