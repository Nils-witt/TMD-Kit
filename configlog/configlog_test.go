package configlog_test

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"nilswitt.dev/tmd-kit/configlog"
	"nilswitt.dev/tmd-kit/logging"
)

// databaseURL is the connection string the masking tests set.
const databaseURL = "DATABASE_URL"

// remoteToken is the secret variable the masking tests set.
const remoteToken = "REMOTE_TOKEN"

// password is a made-up secret the output must not contain.
const password = "verysecretpw42"

type proxies struct {
	Trusted string `env:"TRUSTED_PROXIES"`
}

type testConfig struct {
	Addr     string `env:"HTTP_ADDR" envDefault:":8080"`
	Database string `env:"DATABASE_URL,required,notEmpty"`
	AMQP     string `env:"AMQP_URL"`
	Log      logging.Config
	Remote   struct {
		URL          string        `env:"REMOTE_URL"`
		Token        string        `env:"REMOTE_TOKEN" envDefault:"defaultsecret42"`
		TokenTTL     time.Duration `env:"REMOTE_TOKEN_TTL"`
		BindPassword string        `env:"BIND_PASSWORD"`
	}
	Trusted  string `env:"TRUSTED_PROXIES"`
	Proxies  proxies
	Obsolete []string `env:"-"`
}

// settings runs Log with only the given variables set and returns the logged
// settings.
func settings(t *testing.T, environ, unset map[string]string) []string {
	t.Helper()

	for _, key := range []string{
		"HTTP_ADDR", databaseURL, "AMQP_URL", "LOG_LEVEL", "LOG_FORMAT", "REMOTE_URL", remoteToken,
		"REMOTE_TOKEN_TTL", "BIND_PASSWORD", "TRUSTED_PROXIES", "TZ",
	} {
		t.Setenv(key, environ[key])
	}

	var buf bytes.Buffer

	configlog.Log[testConfig](slog.New(slog.NewJSONHandler(&buf, nil)), unset)

	got := []string{}

	for line := range strings.Lines(buf.String()) {
		var record struct {
			Level, Msg, Setting string
		}
		if err := json.Unmarshal([]byte(line), &record); err != nil {
			t.Fatalf("log line %q: %v", line, err)
		}

		if record.Level != "INFO" || record.Msg != "config" {
			t.Errorf("unexpected record %q", line)
		}

		got = append(got, record.Setting)
	}

	return got
}

func TestLog_Unset(t *testing.T) { //nolint:paralleltest // sets environment variables
	got := settings(t, nil, map[string]string{"AMQP_URL": "logouts not shared"})
	want := []string{
		"HTTP_ADDR unset (default: :8080)",
		"DATABASE_URL unset",
		"AMQP_URL unset (default: logouts not shared)",
		"LOG_LEVEL unset (default: info)",
		"LOG_FORMAT unset (default: json)",
		"REMOTE_URL unset",
		"REMOTE_TOKEN unset (default: *****ret42)",
		"REMOTE_TOKEN_TTL unset",
		"BIND_PASSWORD unset",
		"TRUSTED_PROXIES unset",
		"TZ unset (default: system time zone)",
	}

	if !slices.Equal(got, want) {
		t.Errorf("settings =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestLog_Values(t *testing.T) { //nolint:paralleltest // sets environment variables
	tests := []struct {
		name, key, value, want string
	}{
		{name: "plain value", key: "HTTP_ADDR", value: ":9090", want: `":9090"`},
		{name: "newline is escaped", key: "HTTP_ADDR", value: "a\nb", want: `"a\nb"`},
		{name: "token", key: remoteToken, value: password, want: `"*****tpw42"`},
		{name: "password", key: "BIND_PASSWORD", value: password, want: `"*****tpw42"`},
		{name: "eleven chars keep the last five", key: remoteToken, value: "abcdefghijk", want: `"*****ghijk"`},
		{name: "ten chars are hidden", key: remoteToken, value: "abcdefghij", want: `"*****"`},
		{name: "multibyte counted as runes", key: remoteToken, value: "äöüäöüäöüäöü", want: `"*****öüäöü"`},
		{name: "a setting about tokens is no secret", key: "REMOTE_TOKEN_TTL", value: "168h", want: `"168h"`},
		{ //nolint:gosec // G101: a made-up test URL, not a credential.
			name: "url password", key: databaseURL,
			value: "postgres://app:" + password + "@db:5432/app?sslmode=disable",
			want:  `"postgres://app:%2A%2A%2A%2A%2Atpw42@db:5432/app?sslmode=disable"`,
		},
		{
			name: "query passwords", key: databaseURL,
			value: "postgres://db/app?password=" + password + "&sslpassword=" + password,
			want:  `"postgres://db/app?password=%2A%2A%2A%2A%2Atpw42&sslpassword=%2A%2A%2A%2A%2Atpw42"`,
		},
		{name: "url without password", key: databaseURL, value: "postgres://app@db/app", want: `"postgres://app@db/app"`},
		{
			name: "key value dsn is masked whole", key: databaseURL,
			value: "host=db user=app password=" + password, want: `"*****tpw42"`,
		},
		{
			name: "unescaped hash in the password", key: "AMQP_URL",
			value: "amqp://app:12#" + password + "@rabbitmq:5672/", want: `"*****5672/"`,
		},
		{ //nolint:gosec // G101: a made-up test URL, not a credential.
			name: "password in any url", key: "REMOTE_URL",
			value: "https://app:" + password + "@remote", want: `"https://app:%2A%2A%2A%2A%2Atpw42@remote"`,
		},
		{name: "list of urls", key: "REMOTE_URL", value: "https://a, https://b", want: `"https://a, https://b"`},
	}

	for _, tt := range tests { //nolint:paralleltest // sets environment variables
		t.Run(tt.name, func(t *testing.T) {
			got := settings(t, map[string]string{tt.key: tt.value}, nil)

			if strings.Contains(strings.Join(got, "\n"), password) {
				t.Errorf("settings leak the password: %q", got)
			}

			if want := tt.key + "=" + tt.want; !slices.Contains(got, want) {
				t.Errorf("settings = %q, want one to be %s", got, want)
			}
		})
	}
}

func TestLog_NotAStruct(t *testing.T) {
	t.Parallel()

	var buf bytes.Buffer

	configlog.Log[string](slog.New(slog.NewTextHandler(&buf, nil)), nil)

	if got := buf.String(); !strings.Contains(got, "level=WARN") || !strings.Contains(got, "startup config log skipped") {
		t.Errorf("Log of a non-struct wrote %q, want a warning", got)
	}
}
