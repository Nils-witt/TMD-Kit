package serverid

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/google/uuid"
)

func TestEnsureServerUUIDGeneratesWhenMissing(t *testing.T) {
	t.Parallel()

	dir := filepath.Join(t.TempDir(), "keys")

	id, replaced, err := EnsureServerUUID(dir)
	if err != nil {
		t.Fatalf("EnsureServerUUID: %v", err)
	}

	if id.Version() != 7 {
		t.Fatalf("EnsureServerUUID returned %s, want a version 7 uuid", id)
	}

	if replaced != uuid.Nil {
		t.Fatalf("EnsureServerUUID reported replacing %s, but there was no file", replaced)
	}

	raw, err := os.ReadFile(filepath.Join(dir, FileName))
	if err != nil {
		t.Fatalf("read %s: %v", FileName, err)
	}

	stored, err := uuid.Parse(string(raw[:len(raw)-1])) // trailing newline
	if err != nil {
		t.Fatalf("parse stored uuid: %v", err)
	}

	if stored != id {
		t.Fatalf("stored uuid %s does not match returned uuid %s", stored, id)
	}
}

func TestEnsureServerUUIDIsStableAcrossCalls(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()

	first, _, err := EnsureServerUUID(dir)
	if err != nil {
		t.Fatalf("EnsureServerUUID (first call): %v", err)
	}

	second, replaced, err := EnsureServerUUID(dir)
	if err != nil {
		t.Fatalf("EnsureServerUUID (second call): %v", err)
	}

	if replaced != uuid.Nil {
		t.Fatalf("EnsureServerUUID replaced its own v7 uuid %s", replaced)
	}

	if first != second {
		t.Fatalf("EnsureServerUUID returned different UUIDs across calls: %s vs %s", first, second)
	}
}

func TestEnsureServerUUIDRejectsCorruptFile(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()

	if err := os.WriteFile(filepath.Join(dir, FileName), []byte("not-a-uuid\n"), 0o600); err != nil {
		t.Fatalf("write corrupt uuid file: %v", err)
	}

	if _, _, err := EnsureServerUUID(dir); err == nil {
		t.Fatal("EnsureServerUUID with a corrupt server.uuid file should return an error")
	}
}

func TestEnsureServerUUIDReplacesLegacyVersion(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	legacy := uuid.MustParse("6f1c2a3b-4d5e-4f60-8a1b-2c3d4e5f6a7b")

	if err := os.WriteFile(filepath.Join(dir, FileName), []byte(legacy.String()+"\n"), 0o600); err != nil {
		t.Fatalf("write legacy uuid file: %v", err)
	}

	id, replaced, err := EnsureServerUUID(dir)
	if err != nil {
		t.Fatalf("EnsureServerUUID: %v", err)
	}

	if replaced != legacy {
		t.Fatalf("replaced = %s, want %s", replaced, legacy)
	}

	if id.Version() != 7 {
		t.Fatalf("EnsureServerUUID returned %s, want a version 7 uuid", id)
	}

	again, replaced, err := EnsureServerUUID(dir)
	if err != nil {
		t.Fatalf("EnsureServerUUID (second call): %v", err)
	}

	if again != id || replaced != uuid.Nil {
		t.Fatalf("second call = (%s, replaced %s), want (%s, replaced nil)", again, replaced, id)
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read dir: %v", err)
	}

	if len(entries) != 1 {
		t.Fatalf("keys dir has %d entries, want only %s (temp file left behind?)", len(entries), FileName)
	}
}

func TestLoad(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()

	if _, err := Load(dir); !os.IsNotExist(errors.Unwrap(err)) {
		t.Errorf("Load of an empty directory: %v, want a missing file", err)
	}

	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Errorf("Load wrote %v, %v", entries, err)
	}

	want, _, err := EnsureServerUUID(dir)
	if err != nil {
		t.Fatal(err)
	}

	if got, err := Load(dir); err != nil || got != want {
		t.Errorf("Load = %s, %v, want %s", got, err, want)
	}

	if err := os.WriteFile(filepath.Join(dir, FileName), []byte(uuid.NewString()), 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := Load(dir); err == nil {
		t.Error("Load accepted a UUIDv4")
	}
}
