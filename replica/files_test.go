package replica_test

import (
	"bytes"
	"context"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"nilswitt.dev/tmd-kit/replica"
)

type readSeekNopCloser struct{ io.ReadSeeker }

func (readSeekNopCloser) Close() error { return nil }

func testFiles(t *testing.T, c *cluster) {
	t.Helper()

	content := bytes.Repeat([]byte("0123456789"), 1000)
	sum := sha256.Sum256(content)
	digest := hex.EncodeToString(sum[:])

	var ranges []string

	missing := hex.EncodeToString(make([]byte, sha256.Size))
	altered := hex.EncodeToString(bytes.Repeat([]byte{1}, sha256.Size))

	h, err := replica.NewHandler(c.source(t, "files").store, replica.HandlerOptions{
		ID: sourceID,
		PublicKey: func(_ context.Context, id string) (*rsa.PublicKey, error) {
			if id != cacheID {
				return nil, nil
			}

			return &c.key.PublicKey, nil
		},
		Files: func(_ context.Context, d string) (io.ReadSeekCloser, error) {
			if d == missing {
				return nil, fs.ErrNotExist
			}

			ranges = append(ranges, d)

			return readSeekNopCloser{bytes.NewReader(content)}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)

	client := newClient(t, srv.URL, sourceID, cacheID, c.key)

	file := func(t *testing.T, held []byte) *os.File {
		t.Helper()

		f, err := os.Create(filepath.Join(t.TempDir(), "file"))
		if err != nil {
			t.Fatal(err)
		}

		t.Cleanup(func() { _ = f.Close() })

		if _, err := f.Write(held); err != nil {
			t.Fatal(err)
		}

		return f
	}

	tooLong := append(bytes.Clone(content), 'x')

	for _, tt := range []struct {
		name, digest string
		held         []byte
		want         error
		wantContent  []byte
	}{
		{"whole", digest, nil, nil, content},
		{"resumed", digest, content[:4321], nil, content},
		{"already there", digest, content, nil, content},
		{"held something else", digest, []byte("other"), replica.ErrInvalid, nil},
		{"held too much", digest, tooLong, replica.ErrInvalid, nil},
		{"altered by the remote", altered, nil, replica.ErrInvalid, nil},
		{"missing", missing, nil, replica.ErrGone, nil},
		{"no digest", "../status", nil, replica.ErrInvalid, nil},
	} {
		f := file(t, tt.held)
		if err := client.Download(t.Context(), tt.digest, f); !errors.Is(err, tt.want) {
			t.Errorf("%s: got %v, want %v", tt.name, err, tt.want)
		}

		if got, err := os.ReadFile(f.Name()); err != nil || !bytes.Equal(got, tt.wantContent) {
			t.Errorf("%s: the file has %d bytes (%v), want %d", tt.name, len(got), err, len(tt.wantContent))
		}
	}

	served := len(ranges)

	stranger := newClient(t, srv.URL, sourceID, "stranger", c.key)
	if err := stranger.Download(t.Context(), digest, file(t, nil)); err == nil || len(ranges) != served {
		t.Errorf("an unknown instance got a file (%v)", err)
	}
}

func testDisable(t *testing.T, c *cluster) {
	t.Helper()

	fresh := c.database(t, "never_enabled")
	if err := replica.Disable(t.Context(), fresh); err != nil {
		t.Fatalf("a database without a role: %v", err)
	}

	src := c.source(t, "disabled")
	exec(t, src.pool, `INSERT INTO missions (id, name) VALUES (1, 'one')`)

	for range 2 {
		if err := replica.Disable(t.Context(), src.pool); err != nil {
			t.Fatal(err)
		}
	}

	exec(t, src.pool, `INSERT INTO missions (id, name) VALUES (2, 'two')`)

	var pending int
	if err := src.pool.QueryRow(t.Context(), `SELECT count(*) FROM replica_pending`).Scan(&pending); err != nil || pending != 0 {
		t.Errorf("%d changes recorded after Disable (%v)", pending, err)
	}

	// Enabled again, a cache gets what was written in between.
	if _, err := replica.Setup(t.Context(), src.pool, setupOptions(replica.RoleSource, "1")); err != nil {
		t.Fatal(err)
	}

	src.sequence(t)
	src.snapshot(t)

	ca := c.cache(t, "after_disabled", replica.Remotes{Source: serve(t, src.store, c.key)})
	ca.sync(t)
	assertSame(t, src.pool, ca.pool)
}
