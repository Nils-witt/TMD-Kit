// Command yamlcheck verifies that the given files are syntactically valid
// YAML (multi-document files are supported). Used by the pre-commit hook.
package main

import (
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/goccy/go-yaml"
)

func main() {
	failed := false

	for _, path := range os.Args[1:] {
		if err := check(path); err != nil {
			fmt.Fprintf(os.Stderr, "%s: %v\n", path, err)

			failed = true
		}
	}

	if failed {
		os.Exit(1)
	}
}

func check(path string) error {
	f, err := os.Open(path) //nolint:gosec // path comes from the developer's own staged files
	if err != nil {
		return fmt.Errorf("opening: %w", err)
	}
	defer func() { _ = f.Close() }() // read-only: a close error loses nothing

	dec := yaml.NewDecoder(f)

	for {
		var doc any
		if err := dec.Decode(&doc); err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}

			return fmt.Errorf("invalid YAML: %w", err)
		}
	}
}
