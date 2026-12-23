package replica

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// payloadVersion is the version of the wire format, pinned by
// contract_test.go.
const payloadVersion = 1

// signatureContext keeps a signature from being taken for one of anything
// else signed with the same server key.
const signatureContext = "tmd-replica-v1\x00"

type payloadKind string

const (
	kindBatch    payloadKind = "batch"
	kindSnapshot payloadKind = "snapshot"
)

type operation string

const (
	opUpsert   operation = "upsert"
	opDelete   operation = "delete"
	opTruncate operation = "truncate"
)

// change is one row change, in the order it was made.
type change struct {
	Table string    `json:"t"`
	Op    operation `json:"o"`
	// TX is the source's transaction (xid8), 0 in a snapshot.
	TX  uint64          `json:"x,string,omitempty"`
	Row json.RawMessage `json:"r,omitempty"`
}

// payload is a batch of the log or a chunk of a snapshot.
type payload struct {
	Version int         `json:"v"`
	Kind    payloadKind `json:"kind"`
	Service string      `json:"service"`
	Epoch   string      `json:"epoch"`
	Schema  string      `json:"schema"`
	// Position of the batch; for a snapshot, of the last batch it contains.
	Position int64 `json:"position"`
	// Hash is that of the batch before; for a snapshot, of the one at
	// Position.
	Hash []byte    `json:"hash"`
	At   time.Time `json:"at"`
	// Final ends a group: transactions may span batches, so a cache only
	// commits after a final one. For a snapshot it marks the last chunk.
	Final   bool     `json:"final"`
	Changes []change `json:"changes"`

	SnapshotID string `json:"snapshot_id,omitempty"`
	Index      int64  `json:"index,omitempty"`
	// PGSnapshot is the pg_snapshot the snapshot was read in: it contains
	// the changes of the transactions visible in it, even those that only
	// later batches list.
	PGSnapshot string `json:"pg_snapshot,omitempty"`
}

// Envelope is a payload as the source signed it.
type Envelope struct {
	Payload   []byte `json:"payload"`
	Signature []byte `json:"signature"`
}

func payloadHash(b []byte) []byte {
	sum := sha256.Sum256(b)
	return sum[:]
}

func signedDigest(b []byte) []byte {
	return payloadHash(append([]byte(signatureContext), b...))
}

func seal(key *rsa.PrivateKey, p *payload) (Envelope, error) {
	b, err := json.Marshal(p)
	if err != nil {
		return Envelope{}, fmt.Errorf("replica: encoding a payload: %w", err)
	}

	sig, err := rsa.SignPSS(rand.Reader, key, crypto.SHA256, signedDigest(b), nil)
	if err != nil {
		return Envelope{}, fmt.Errorf("replica: signing a payload: %w", err)
	}

	return Envelope{Payload: b, Signature: sig}, nil
}

// open verifies e and decodes its payload of the given kind.
func (e Envelope) open(key *rsa.PublicKey, kind payloadKind, service string) (*payload, error) {
	if err := rsa.VerifyPSS(key, crypto.SHA256, signedDigest(e.Payload), e.Signature, nil); err != nil {
		return nil, fmt.Errorf("%w: signature: %w", ErrInvalid, err)
	}

	var p payload
	if err := json.Unmarshal(e.Payload, &p); err != nil {
		return nil, fmt.Errorf("%w: decoding: %w", ErrInvalid, err)
	}

	if p.Version != payloadVersion || p.Kind != kind || p.Service != service {
		return nil, fmt.Errorf("%w: version %d %s of service %q", ErrInvalid, p.Version, p.Kind, p.Service)
	}

	return &p, nil
}

// ParsePublicKey reads the PEM-encoded public key of an instance
// (serverkey.PublicKeyPEM).
func ParsePublicKey(publicPEM string) (*rsa.PublicKey, error) {
	block, _ := pem.Decode([]byte(publicPEM))
	if block == nil {
		return nil, errors.New("replica: the public key is not a pem file")
	}

	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("replica: parsing the public key: %w", err)
	}

	key, ok := parsed.(*rsa.PublicKey)
	if !ok {
		return nil, errors.New("replica: the public key is not an rsa key")
	}

	return key, nil
}

// txSnapshot is a parsed pg_snapshot. Its zero value sees no transaction.
type txSnapshot struct {
	xmin, xmax uint64
	running    map[uint64]struct{}
}

// parseTXSnapshot reads the "xmin:xmax:xip,…" form; empty is the zero value.
func parseTXSnapshot(s string) (txSnapshot, error) {
	if s == "" {
		return txSnapshot{}, nil
	}

	parts := strings.Split(s, ":")
	if len(parts) != 3 {
		return txSnapshot{}, fmt.Errorf("replica: malformed pg_snapshot %q", s)
	}

	xmin, minErr := strconv.ParseUint(parts[0], 10, 64)
	xmax, maxErr := strconv.ParseUint(parts[1], 10, 64)

	if err := errors.Join(minErr, maxErr); err != nil {
		return txSnapshot{}, fmt.Errorf("replica: pg_snapshot %q: %w", s, err)
	}

	out := txSnapshot{xmin: xmin, xmax: xmax, running: map[uint64]struct{}{}}

	for part := range strings.SplitSeq(parts[2], ",") {
		if part == "" {
			continue
		}

		tx, err := strconv.ParseUint(part, 10, 64)
		if err != nil {
			return txSnapshot{}, fmt.Errorf("replica: pg_snapshot %q: %w", s, err)
		}

		out.running[tx] = struct{}{}
	}

	return out, nil
}

// sees reports whether the committed transaction tx is in the snapshot.
func (s txSnapshot) sees(tx uint64) bool {
	if tx < s.xmin {
		return true
	}

	_, running := s.running[tx]

	return tx < s.xmax && !running
}

func sameHash(a, b []byte) bool { return bytes.Equal(a, b) }
