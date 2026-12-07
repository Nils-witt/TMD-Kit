package logging_test

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"

	"nilswitt.dev/tmd-kit/logging"
)

func TestFormat_UnmarshalText(t *testing.T) {
	t.Parallel()

	tests := []struct {
		in      string
		want    logging.Format
		wantErr bool
	}{
		{in: "json", want: logging.FormatJSON},
		{in: "text", want: logging.FormatText},
		{in: "JSON", wantErr: true},
		{in: "", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			t.Parallel()

			var f logging.Format

			err := f.UnmarshalText([]byte(tt.in))
			if (err != nil) != tt.wantErr || f != tt.want {
				t.Errorf("UnmarshalText(%q) = %q, %v", tt.in, f, err)
			}
		})
	}
}

func TestNew(t *testing.T) {
	t.Parallel()

	t.Run("json by default", func(t *testing.T) {
		t.Parallel()

		var buf bytes.Buffer

		logging.New(&buf, logging.Config{}).Info("hello", "k", "v")

		var m map[string]any
		if err := json.Unmarshal(buf.Bytes(), &m); err != nil || m["msg"] != "hello" || m["k"] != "v" {
			t.Errorf("not a JSON record: %q (%v)", buf.String(), err)
		}
	})

	t.Run("text and level", func(t *testing.T) {
		t.Parallel()

		var buf bytes.Buffer

		log := logging.New(&buf, logging.Config{Level: slog.LevelWarn, Format: logging.FormatText})
		log.Info("dropped")
		log.Warn("kept")

		if out := buf.String(); strings.Contains(out, "dropped") || !strings.Contains(out, "msg=kept") {
			t.Errorf("output = %q", out)
		}
	})
}
