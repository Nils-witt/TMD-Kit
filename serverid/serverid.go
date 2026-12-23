// Package serverid gives this instance a persistent UUID, stored in the keys
// directory next to serverkey's key pair.
package serverid

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/google/uuid"
)

// FileName is the server UUID file within the keys directory.
const FileName = "server.uuid"

// EnsureServerUUID returns the UUIDv7 in dir's server.uuid, creating it on
// first startup.
//
// An existing UUID of another version (instances started before IDs became
// UUIDv7 got a v4) is replaced and returned as replaced, otherwise uuid.Nil.
// The server UUID doubles as this instance's API key id on its sync remotes,
// which only accept UUIDv7, but replacing it breaks sync until each remote
// re-registers it, so the caller must tell the operator.
func EnsureServerUUID(dir string) (id, replaced uuid.UUID, err error) {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return uuid.UUID{}, uuid.UUID{}, fmt.Errorf("create keys dir: %w", err)
	}

	path := filepath.Join(dir, FileName)

	existing, err := os.ReadFile(path) //nolint:gosec // G304: dir is a server-operator-supplied startup flag, not request input
	if err == nil {
		id, err := uuid.Parse(strings.TrimSpace(string(existing)))
		if err != nil {
			return uuid.UUID{}, uuid.UUID{}, fmt.Errorf("parse %s: %w", path, err)
		}

		if id.Version() == 7 {
			return id, uuid.UUID{}, nil
		}

		replaced = id
	} else if !os.IsNotExist(err) {
		return uuid.UUID{}, uuid.UUID{}, fmt.Errorf("read %s: %w", path, err)
	}

	id = uuid.Must(uuid.NewV7())

	if err := writeFileAtomic(path, []byte(id.String()+"\n")); err != nil {
		return uuid.UUID{}, uuid.UUID{}, fmt.Errorf("write %s: %w", path, err)
	}

	return id, replaced, nil
}

// Load returns the UUIDv7 in dir's server.uuid without ever writing to dir,
// for a service that uses the identity of another one.
func Load(dir string) (uuid.UUID, error) {
	path := filepath.Join(dir, FileName)

	b, err := os.ReadFile(path) //nolint:gosec // G304: dir is set by the operator, not request input
	if err != nil {
		return uuid.UUID{}, fmt.Errorf("read server uuid: %w", err)
	}

	id, err := uuid.Parse(strings.TrimSpace(string(b)))
	if err != nil {
		return uuid.UUID{}, fmt.Errorf("parse %s: %w", path, err)
	}

	if id.Version() != 7 {
		return uuid.UUID{}, fmt.Errorf("%s is not a UUIDv7", path)
	}

	return id, nil
}

// writeFileAtomic renames a temporary file into place, so a crash can't leave
// path empty or truncated.
func writeFileAtomic(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}

	defer os.Remove(tmp.Name()) //nolint:errcheck // best effort: after a successful rename the file is already gone

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}

	if err := tmp.Close(); err != nil {
		return err
	}

	// An instance identifier is meant to be readable, not a secret.
	if err := os.Chmod(tmp.Name(), 0o644); err != nil { //nolint:gosec // G302: see above
		return err
	}

	return os.Rename(tmp.Name(), path)
}
