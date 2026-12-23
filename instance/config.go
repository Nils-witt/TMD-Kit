// Package instance gives a service its part in a stack with read-only caches
// (replica): from its configuration and its list of tables, it records the
// changes for the caches, or follows the cloud and refuses writes.
//
// The services of one stack share one identity, the API's: they read its keys
// directory (serverid, serverkey) and ask the API which caches are registered.
// So an admin registers a vehicle once, and a cache needs one ID and one public
// key of the cloud for all its services. The API itself does not use this
// package: it keeps the list.
package instance

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/google/uuid"

	"nilswitt.dev/tmd-kit/replica"
)

// Role is what the instance does in a stack with read-only caches.
type Role string

// The roles.
const (
	// RoleNone is an instance without caches.
	RoleNone Role = ""
	// RoleCloud is the writable instance the caches follow.
	RoleCloud Role = "cloud"
	// RoleCache is a read-only copy of the cloud.
	RoleCache Role = "cache"
)

// Config is the part of a service's configuration, with the variable names
// every service shares. Embed it in the service's caarlos0/env Config struct
// and call Validate.
type Config struct {
	Role Role `env:"INSTANCE_ROLE"`
	// KeysDir is the API's KEYS_DIR, mounted read-only.
	KeysDir string `env:"INSTANCE_KEYS_DIR"`
	// APIURL is where this service reaches the API of its own stack.
	APIURL string `env:"INSTANCE_API_URL"`
	// CloudURL is the origin of this service at the cloud.
	CloudURL string `env:"CLOUD_URL"`
	// CloudServerID and the public key in CloudPublicKeyFile (PEM) are what
	// the cloud's API logs at startup. A cache trusts whatever is signed
	// with that key, so it is configured rather than taken from the list.
	CloudServerID      string `env:"CLOUD_SERVER_ID"`
	CloudPublicKeyFile string `env:"CLOUD_PUBLIC_KEY_FILE"`
	// AllowHTTP lets a cache follow http:// URLs, for development: the data
	// would cross the network readable.
	AllowHTTP bool `env:"REPLICA_ALLOW_HTTP" envDefault:"false"`
}

// ReadOnly reports whether the instance is a cache.
func (c *Config) ReadOnly() bool { return c.Role == RoleCache }

// Validate trims the values and rejects an incomplete configuration.
func (c *Config) Validate() error {
	c.Role = Role(strings.TrimSpace(string(c.Role)))
	c.KeysDir = strings.TrimSpace(c.KeysDir)
	c.APIURL = trimURL(c.APIURL)
	c.CloudURL = trimURL(c.CloudURL)
	c.CloudServerID = strings.ToLower(strings.TrimSpace(c.CloudServerID))
	c.CloudPublicKeyFile = strings.TrimSpace(c.CloudPublicKeyFile)

	switch c.Role {
	case RoleNone:
		return nil
	case RoleCloud, RoleCache:
	default:
		return fmt.Errorf("INSTANCE_ROLE must be empty, %s or %s", RoleCloud, RoleCache)
	}

	if c.KeysDir == "" || c.APIURL == "" {
		return errors.New("INSTANCE_ROLE requires INSTANCE_KEYS_DIR and INSTANCE_API_URL")
	}

	if c.Role == RoleCloud {
		return nil
	}

	if c.CloudURL == "" || c.CloudServerID == "" || c.CloudPublicKeyFile == "" {
		return errors.New("INSTANCE_ROLE=cache requires CLOUD_URL, CLOUD_SERVER_ID and CLOUD_PUBLIC_KEY_FILE")
	}

	if err := uuid.Validate(c.CloudServerID); err != nil {
		return errors.New("CLOUD_SERVER_ID must be a UUID")
	}

	return nil
}

// CloudPublicKey reads the PEM-encoded public key of the cloud, which signs
// the log and the offline passes (offlinepass.Options.PublicKeyPEM).
func (c *Config) CloudPublicKey() (string, error) {
	b, err := os.ReadFile(c.CloudPublicKeyFile)
	if err != nil {
		return "", fmt.Errorf("CLOUD_PUBLIC_KEY_FILE: %w", err)
	}

	if _, err := replica.ParsePublicKey(string(b)); err != nil {
		return "", fmt.Errorf("CLOUD_PUBLIC_KEY_FILE: %w", err)
	}

	return string(b), nil
}

func trimURL(s string) string { return strings.TrimRight(strings.TrimSpace(s), "/") }
