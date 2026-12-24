// Package configlog logs the configuration a TMD service starts with, one
// record per environment variable, so a misconfigured deployment shows what
// it runs with. Secrets are masked.
//
// Which variables hold a secret is decided by their name, so a new one is
// masked without anyone listing it: name them *_SECRET, *_TOKEN, *_PASSWORD
// or *_KEY. Passwords inside URLs are masked in every variable.
package configlog

import (
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/caarlos0/env/v11"
)

// secretVisibleChars is how many trailing characters of a secret the log
// shows: enough to tell which secret is configured, not enough to use it.
const secretVisibleChars = 5

// secretSuffixes end the names of the variables that are secrets as a whole.
var secretSuffixes = []string{"_SECRET", "_TOKEN", "_PASSWORD", "_KEY"}

// connectionVars are connection strings. Unlike other values, one that isn't
// a URL is masked as a whole, as it may hold a password anywhere.
var connectionVars = []string{"DATABASE_URL", "REDIS_URL", "AMQP_URL"}

// passwordParams are the query parameters PostgreSQL takes passwords in.
var passwordParams = []string{"password", "sslpassword"}

// Log writes a record to log for every environment variable the caarlos0/env
// struct T reads, in the order of its fields, and for TZ. unset describes
// what an unset variable without a default stands for, by variable name; it
// may be nil.
//
// Call it once the configuration has loaded, so the variables of a .env file
// are in the environment.
func Log[T any](log *slog.Logger, unset map[string]string) {
	params, err := env.GetFieldParams(new(T))
	if err != nil {
		log.Warn("startup config log skipped", "error", err)
		return
	}

	seen := make(map[string]bool, len(params))

	for _, p := range params {
		// Two structs may read the same variable, e.g. TRUSTED_PROXIES.
		if p.Ignored || seen[p.Key] {
			continue
		}

		seen[p.Key] = true

		def := unset[p.Key]
		if p.HasDefaultValue {
			def = mask(p.Key, p.DefaultValue)
		}

		log.Info("config", "setting", format(p.Key, os.Getenv(p.Key), def))
	}

	log.Info("config", "setting", format("TZ", os.Getenv("TZ"), "system time zone"))
}

// format renders one setting. def is what applies when value is empty.
func format(key, value, def string) string {
	switch {
	case value != "":
		// Quoted, so a value holding a newline can't forge further log lines.
		return key + "=" + strconv.Quote(mask(key, value))
	case def != "":
		return fmt.Sprintf("%s unset (default: %s)", key, def)
	default:
		return key + " unset"
	}
}

// mask hides value if key names a secret, or the passwords inside it.
func mask(key, value string) string {
	isSecret := slices.ContainsFunc(secretSuffixes, func(suffix string) bool {
		return strings.HasSuffix(key, suffix)
	})

	switch {
	case value == "":
		return ""
	case isSecret:
		return maskSecret(value)
	case slices.Contains(connectionVars, key), mayHoldPassword(value):
		return maskURL(value)
	default:
		return value
	}
}

// mayHoldPassword reports whether value looks like a URL with credentials.
func mayHoldPassword(value string) bool {
	return strings.Contains(value, "://") &&
		(strings.Contains(value, "@") || strings.Contains(value, "password="))
}

// maskSecret keeps the last secretVisibleChars characters of s. A short
// secret would be shown in large part, so it is hidden entirely.
func maskSecret(s string) string {
	hidden := strings.Repeat("*", secretVisibleChars)

	r := []rune(s)
	if len(r) <= 2*secretVisibleChars {
		return hidden
	}

	return hidden + string(r[len(r)-secretVisibleChars:])
}

// maskURL masks the passwords in a URL and keeps the rest readable. Anything
// it can't take apart for certain is masked as a whole.
func maskURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return maskSecret(raw)
	}

	// An unescaped "/", "?" or "#" in a password ends the host early and
	// leaves the "@" and part of the password behind it.
	if strings.Contains(u.Path+u.RawQuery+u.Fragment, "@") {
		return maskSecret(raw)
	}

	if pw, ok := u.User.Password(); ok {
		u.User = url.UserPassword(u.User.Username(), maskSecret(pw))
	}

	q := u.Query()

	hasPassword := false

	for _, name := range passwordParams {
		if q.Has(name) {
			q.Set(name, maskSecret(q.Get(name)))

			hasPassword = true
		}
	}

	if hasPassword {
		u.RawQuery = q.Encode()
	}

	return u.String()
}
