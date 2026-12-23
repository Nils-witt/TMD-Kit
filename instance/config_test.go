package instance

import (
	"log/slog"
	"testing"
)

func testLog(t *testing.T) *slog.Logger {
	t.Helper()

	return slog.New(slog.NewTextHandler(t.Output(), nil))
}

func TestConfig_Validate(t *testing.T) {
	t.Parallel()

	cache := func(change func(c *Config)) Config {
		c := Config{
			Role: RoleCache, KeysDir: "/keys", APIURL: "http://api:8080/", CloudURL: " https://units.example/ ",
			CloudServerID: "0190A0B0-0000-7000-8000-000000000001", CloudPublicKeyFile: "/cloud.pem",
		}
		change(&c)

		return c
	}

	for name, tt := range map[string]struct {
		cfg Config
		ok  bool
	}{
		"no role":              {Config{}, true},
		"cloud":                {Config{Role: RoleCloud, KeysDir: "/keys", APIURL: "http://api:8080"}, true},
		"cloud without keys":   {Config{Role: RoleCloud, APIURL: "http://api:8080"}, false},
		"cloud without api":    {Config{Role: RoleCloud, KeysDir: "/keys"}, false},
		"unknown role":         {Config{Role: "vehicle"}, false},
		"cache":                {cache(func(*Config) {}), true},
		"cache without url":    {cache(func(c *Config) { c.CloudURL = "" }), false},
		"cache without key":    {cache(func(c *Config) { c.CloudPublicKeyFile = "" }), false},
		"cache with a bad uid": {cache(func(c *Config) { c.CloudServerID = "elw" }), false},
	} {
		if err := tt.cfg.Validate(); (err == nil) != tt.ok {
			t.Errorf("%s: %v", name, err)
		}
	}

	c := cache(func(*Config) {})
	if err := c.Validate(); err != nil || c.CloudURL != "https://units.example" || c.APIURL != "http://api:8080" {
		t.Errorf("Validate left %+v, %v", c, err)
	}
}
