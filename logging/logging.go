// Package logging sets up the log/slog logger of a TMD service the same way
// in every service: LOG_LEVEL and LOG_FORMAT choose the level and the output
// format, and every record written with a request's context carries its
// request ID.
package logging

import (
	"fmt"
	"io"
	"log/slog"
)

// Format is the output format of the log records.
type Format string

// The supported formats.
const (
	// FormatJSON writes one JSON object per record, for log collectors.
	FormatJSON Format = "json"
	// FormatText writes logfmt-style key=value lines, for people.
	FormatText Format = "text"
)

// UnmarshalText accepts "json" or "text", so caarlos0/env can parse Config.
func (f *Format) UnmarshalText(b []byte) error {
	switch v := Format(b); v {
	case FormatJSON, FormatText:
		*f = v
		return nil
	default:
		return fmt.Errorf("log format %q is neither %q nor %q", v, FormatJSON, FormatText)
	}
}

// Config is the logging part of a service's configuration. Embed it in the
// service's caarlos0/env Config struct.
type Config struct {
	// Level is the minimum level written: debug, info, warn or error.
	Level slog.Level `env:"LOG_LEVEL" envDefault:"info"`
	// Format is json (the default) or text.
	Format Format `env:"LOG_FORMAT" envDefault:"json"`
}

// New returns a logger writing to w as c says. An empty Format is JSON.
func New(w io.Writer, c Config) *slog.Logger {
	opts := &slog.HandlerOptions{Level: c.Level}

	var h slog.Handler
	if c.Format == FormatText {
		h = slog.NewTextHandler(w, opts)
	} else {
		h = slog.NewJSONHandler(w, opts)
	}

	return slog.New(NewHandler(h))
}
