package tokens_test

import (
	"errors"
	"regexp"
	"strings"
	"testing"
	"time"

	"nilswitt.dev/tmd-kit/tokens"
)

const address = "address"

// tokenPattern is the secret-scanning pattern of the README and
// .gitleaks.toml: every generated token must match it.
var tokenPattern = regexp.MustCompile(`^tmd_[a-z][a-z0-9-]{0,62}_(api|mcp)_[0-9A-Za-z]{43}$`)

func TestGenerate(t *testing.T) {
	t.Parallel()

	seen := map[string]bool{}

	for range 200 {
		tok, err := tokens.Generate("tiles", tokens.KindAPI)
		if err != nil {
			t.Fatal(err)
		}

		if !tokenPattern.MatchString(tok) || !tokens.HasKind(tok, "tiles", tokens.KindAPI) {
			t.Fatalf("%q does not have the token format", tok)
		}

		if seen[tok] {
			t.Fatalf("%q generated twice", tok)
		}

		seen[tok] = true
	}

	for _, bad := range [][2]string{{"Tiles", tokens.KindAPI}, {"tiles", "session"}, {"", tokens.KindMCP}, {"a_b", tokens.KindAPI}} {
		if _, err := tokens.Generate(bad[0], bad[1]); !errors.Is(err, tokens.ErrInvalid) {
			t.Errorf("Generate(%q, %q) err = %v, want ErrInvalid", bad[0], bad[1], err)
		}
	}
}

func TestHasKind(t *testing.T) {
	t.Parallel()

	tok, err := tokens.Generate(address, tokens.KindMCP)
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name, token, service, kind string
		want                       bool
	}{
		{"match", tok, address, tokens.KindMCP, true},
		{"other kind", tok, address, tokens.KindAPI, false},
		{"other service", tok, "api", tokens.KindMCP, false},
		{"truncated", tok[:len(tok)-1], address, tokens.KindMCP, false},
		{"legacy prefix", "asv_" + strings.Repeat("a", 43), address, tokens.KindAPI, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			if got := tokens.HasKind(tt.token, tt.service, tt.kind); got != tt.want {
				t.Errorf("HasKind = %t, want %t", got, tt.want)
			}
		})
	}
}

func TestHint(t *testing.T) {
	t.Parallel()

	tok := tokens.Prefix("units", tokens.KindAPI) + strings.Repeat("x", 39) + "WXYZ"
	if got := tokens.Hint(tok); got != "tmd_units_api_…WXYZ" {
		t.Errorf("Hint = %q", got)
	}

	if got := tokens.Hint("short"); got != "…" {
		t.Errorf("Hint of a malformed token = %q, want no part of it", got)
	}
}

func TestOwners(t *testing.T) {
	t.Parallel()

	owner, err := tokens.ServiceOwner("tiles")
	if err != nil || owner != "service:tiles" || tokens.OwnerKindOf(owner) != tokens.OwnerService {
		t.Errorf("ServiceOwner = %q, %v", owner, err)
	}

	if tokens.OwnerKindOf("3f2b1c4d-5e6f") != tokens.OwnerUser {
		t.Error("a sub is not a user")
	}

	if _, err := tokens.ServiceOwner("Tiles:x"); !errors.Is(err, tokens.ErrInvalid) {
		t.Errorf("err = %v, want ErrInvalid", err)
	}
}

func TestCheckSpec(t *testing.T) {
	t.Parallel()

	now := time.Now()
	past, future := now.Add(-time.Minute), now.Add(time.Hour)

	if name, err := tokens.CheckSpec("  ci  ", &future, now); err != nil || name != "ci" {
		t.Errorf("CheckSpec = %q, %v", name, err)
	}

	for name, tt := range map[string]struct {
		name string
		exp  *time.Time
	}{
		"blank":   {"  ", nil},
		"long":    {strings.Repeat("é", 201), nil},
		"expired": {"ci", &past},
	} {
		if _, err := tokens.CheckSpec(tt.name, tt.exp, now); !errors.Is(err, tokens.ErrInvalid) {
			t.Errorf("%s: err = %v, want ErrInvalid", name, err)
		}
	}
}
