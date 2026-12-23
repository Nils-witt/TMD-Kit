package oidcauth_test

import (
	"os"
	"path/filepath"
	"testing"

	"nilswitt.dev/tmd-kit/oidcauth"
	"nilswitt.dev/tmd-kit/oidcauth/oidctest"
)

func TestNew_StartsFromTheCacheWithoutTheProvider(t *testing.T) {
	t.Parallel()

	p := oidctest.New(t, clientID)
	ro := oidctest.New(t, "other")
	opts := oidcauth.Options{
		Issuer: p.Issuer(), Audience: clientID, ReadOnlyIssuers: []string{ro.Issuer()}, CacheDir: filepath.Join(t.TempDir(), "oidc"),
	}

	// No token is verified here: the key sets must be stored at the start.
	if _, err := oidcauth.New(t.Context(), opts); err != nil {
		t.Fatalf("New online: %v", err)
	}

	p.Server.Close()
	ro.Server.Close()

	v, err := oidcauth.New(t.Context(), opts)
	if err != nil {
		t.Fatalf("New offline: %v", err)
	}

	if got, err := v.Verify(t.Context(), p.Token(t, p.Claims())); err != nil || got.Username != "jdoe" {
		t.Errorf("Verify = %+v, %v", got, err)
	}

	if got, err := v.Verify(t.Context(), ro.Token(t, ro.Claims())); err != nil || !got.ReadOnly {
		t.Errorf("Verify of the read-only issuer = %+v, %v", got, err)
	}

	forged := oidctest.New(t, clientID)
	claims := p.Claims()

	if _, err := v.Verify(t.Context(), forged.Token(t, claims)); err == nil {
		t.Error("a token signed with another key was accepted")
	}
}

func TestNew_FailsOfflineWithoutACache(t *testing.T) {
	t.Parallel()

	p := oidctest.New(t, clientID)
	p.Server.Close()

	dir := t.TempDir()
	if _, err := oidcauth.New(t.Context(), oidcauth.Options{Issuer: p.Issuer(), Audience: clientID, CacheDir: dir}); err == nil {
		t.Fatal("New succeeded with neither provider nor stored documents")
	}

	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Errorf("cache after a failure = %v, %v; want it empty", entries, err)
	}
}
