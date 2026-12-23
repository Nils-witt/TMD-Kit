package replica

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"testing"
	"time"
)

const testService = "api"

func testKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}

	return key
}

func TestEnvelope_OpenRefusesWhatTheSourceDidNotSign(t *testing.T) {
	t.Parallel()

	key := testKey(t)

	good, err := seal(key, &payload{Version: payloadVersion, Kind: kindBatch, Service: testService})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := good.open(&key.PublicKey, kindBatch, testService); err != nil {
		t.Fatalf("open: %v", err)
	}

	tampered := Envelope{Payload: append([]byte{}, good.Payload...), Signature: good.Signature}
	tampered.Payload[len(tampered.Payload)-2] ^= 1

	tests := []struct {
		name    string
		e       Envelope
		key     *rsa.PublicKey
		kind    payloadKind
		service string
	}{
		{name: "tampered", e: tampered, key: &key.PublicKey, kind: kindBatch, service: testService},
		{name: "another key", e: good, key: &testKey(t).PublicKey, kind: kindBatch, service: testService},
		{name: "another kind", e: good, key: &key.PublicKey, kind: kindSnapshot, service: testService},
		{name: "another service", e: good, key: &key.PublicKey, kind: kindBatch, service: "tiles"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			if _, err := tt.e.open(tt.key, tt.kind, tt.service); !errors.Is(err, ErrInvalid) {
				t.Errorf("error = %v, want ErrInvalid", err)
			}
		})
	}
}

// Caches and cloud are updated at different times, so the encoding is a
// contract: a change needs a new payloadVersion.
func TestContract_Payload(t *testing.T) {
	t.Parallel()

	at := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)

	tests := []struct {
		name string
		p    payload
		want string
	}{
		{
			name: "batch",
			p: payload{
				Version: 1, Kind: kindBatch, Service: testService, Epoch: "e", Schema: "61-ab", Position: 7, Hash: []byte{1, 2}, At: at, Final: true,
				Changes: []change{
					{Table: "missions", Op: opUpsert, TX: 42, Row: json.RawMessage(`{"id": 1}`)},
					{Table: "missions", Op: opDelete, TX: 43, Row: json.RawMessage(`{"id":2}`)},
					{Table: "tasks", Op: opTruncate, TX: 44},
				},
			},
			want: `{"v":1,"kind":"batch","service":"api","epoch":"e","schema":"61-ab","position":7,"hash":"AQI=",` +
				`"at":"2026-12-23T10:00:00Z","final":true,"changes":[{"t":"missions","o":"upsert","x":"42","r":{"id":1}},` +
				`{"t":"missions","o":"delete","x":"43","r":{"id":2}},{"t":"tasks","o":"truncate","x":"44"}]}`,
		},
		{
			name: "snapshot",
			p: payload{
				Version: 1, Kind: kindSnapshot, Service: testService, Epoch: "e", Schema: "61-ab", Position: 7, Hash: []byte{1, 2}, At: at,
				Changes:    []change{{Table: "missions", Op: opUpsert, Row: json.RawMessage(`{"id":1}`)}},
				SnapshotID: "s", Index: 1, PGSnapshot: "10:12:11",
			},
			want: `{"v":1,"kind":"snapshot","service":"api","epoch":"e","schema":"61-ab","position":7,"hash":"AQI=",` +
				`"at":"2026-12-23T10:00:00Z","final":false,"changes":[{"t":"missions","o":"upsert","r":{"id":1}}],` +
				`"snapshot_id":"s","index":1,"pg_snapshot":"10:12:11"}`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got, err := json.Marshal(&tt.p)
			if err != nil {
				t.Fatal(err)
			}

			if string(got) != tt.want {
				t.Errorf("payload =\n%s, want\n%s", got, tt.want)
			}
		})
	}
}

func TestTXSnapshot_Sees(t *testing.T) {
	t.Parallel()

	s, err := parseTXSnapshot("10:15:11,13")
	if err != nil {
		t.Fatal(err)
	}

	for tx, want := range map[uint64]bool{9: true, 10: true, 11: false, 12: true, 13: false, 14: true, 15: false, 16: false} {
		if got := s.sees(tx); got != want {
			t.Errorf("sees(%d) = %t, want %t", tx, got, want)
		}
	}

	if (txSnapshot{}).sees(1) {
		t.Error("the zero snapshot sees a transaction")
	}

	for _, bad := range []string{"1", "a:2:", "1:2:x"} {
		if _, err := parseTXSnapshot(bad); err == nil {
			t.Errorf("parseTXSnapshot(%q) succeeded", bad)
		}
	}
}

func TestSplit_KeepsOrderAndBounds(t *testing.T) {
	t.Parallel()

	row := json.RawMessage(make([]byte, maxBatchBytes/2+1))
	parts := split([]change{{TX: 1, Row: row}, {TX: 2, Row: row}, {TX: 3}, {TX: 4, Row: row}})

	if len(parts) != 3 || len(parts[0]) != 1 || len(parts[1]) != 2 || parts[2][0].TX != 4 {
		t.Errorf("split into %d parts", len(parts))
	}
}
