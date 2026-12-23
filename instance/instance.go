package instance

import (
	"context"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"nilswitt.dev/tmd-kit/replica"
	"nilswitt.dev/tmd-kit/serverid"
	"nilswitt.dev/tmd-kit/serverkey"
)

// Path is where every service mounts Node.Handler, and where the instances
// expect it at each other.
const Path = "/api/replica"

var errRecentlyFailed = errors.New("it did not answer a moment ago")

// Options are what a service tells about itself.
type Options struct {
	// Service, Schema and Tables are replica.SetupOptions'.
	Service string
	Schema  string
	Tables  replica.Tables
	// URL picks this service's origin of another instance.
	URL func(in *replica.Instance) string
	// OnCommitted is replica.FollowerOptions'. May be nil.
	OnCommitted func(ctx context.Context, tables []string)
	// Files is replica.HandlerOptions'. May be nil.
	Files func(ctx context.Context, digest string) (io.ReadSeekCloser, error)
	Log   *slog.Logger
}

// Node is the service's part in the replication.
type Node struct {
	cfg  Config
	opts Options

	// The rest is unset without a role.
	store     *replica.Store
	id        uuid.UUID
	key       *rsa.PrivateKey
	directory *directory
	handler   http.Handler
	run       func(ctx context.Context)
}

// Open prepares the migrated database of pool for the role in cfg, which must
// be validated. Call it before anything writes. Without a role it makes sure
// that no changes are recorded, and the Node does nothing.
func Open(ctx context.Context, pool *pgxpool.Pool, cfg Config, opts Options) (*Node, error) {
	if opts.Log == nil {
		opts.Log = slog.Default()
	}

	n := &Node{cfg: cfg, opts: opts}

	if cfg.Role == RoleNone {
		if err := replica.Disable(ctx, pool); err != nil {
			return nil, fmt.Errorf("instance: %w", err)
		}

		return n, nil
	}

	if err := n.identify(); err != nil {
		return nil, err
	}

	role := replica.RoleSource
	if cfg.Role == RoleCache {
		role = replica.RoleCache
	}

	var err error

	n.store, err = replica.Setup(ctx, pool, replica.SetupOptions{
		Service: opts.Service, Role: role, Schema: opts.Schema, Tables: opts.Tables,
	})
	if err != nil {
		return nil, fmt.Errorf("instance: %w", err)
	}

	if n.handler, err = replica.NewHandler(n.store, replica.HandlerOptions{
		ID: n.id.String(), PublicKey: n.directory.publicKey, Files: opts.Files, Log: opts.Log,
	}); err != nil {
		return nil, fmt.Errorf("instance: %w", err)
	}

	if cfg.Role == RoleCache {
		err = n.follow()
	} else {
		err = n.record()
	}

	return n, err
}

// identify loads the identity of the stack and connects to its API.
func (n *Node) identify() error {
	var err error

	if n.id, err = serverid.Load(n.cfg.KeysDir); err != nil {
		return fmt.Errorf("INSTANCE_KEYS_DIR must be the keys directory of the API, which has to start first: %w", err)
	}

	if n.key, err = serverkey.LoadPrivateKey(n.cfg.KeysDir); err != nil {
		return fmt.Errorf("INSTANCE_KEYS_DIR: %w", err)
	}

	api, err := replica.NewClient(replica.ClientOptions{
		BaseURL: n.cfg.APIURL + Path, RemoteID: n.id.String(), ID: n.id.String(), Key: n.key,
		// Inside the stack's network; the answer is signed.
		AllowHTTP: true,
	})
	if err != nil {
		return fmt.Errorf("INSTANCE_API_URL: %w", err)
	}

	n.directory = &directory{api: api, log: n.opts.Log, now: time.Now}

	return nil
}

func (n *Node) record() error {
	src, err := replica.NewSource(n.store, replica.SourceOptions{Key: n.key, Log: n.opts.Log})
	if err != nil {
		return fmt.Errorf("instance: %w", err)
	}

	n.run = src.Run

	return nil
}

func (n *Node) follow() error {
	raw, err := n.cfg.CloudPublicKey()
	if err != nil {
		return err
	}

	key, err := replica.ParsePublicKey(raw)
	if err != nil {
		return fmt.Errorf("CLOUD_PUBLIC_KEY_FILE: %w", err)
	}

	if _, err := n.client(n.cfg.CloudURL, n.cfg.CloudServerID); err != nil {
		return fmt.Errorf("CLOUD_URL: %w", err)
	}

	f, err := replica.NewFollower(n.store, replica.FollowerOptions{
		SourceKey: key, OnCommitted: n.opts.OnCommitted, Log: n.opts.Log,
		Remotes: func(ctx context.Context) (replica.Remotes, error) {
			list, err := n.Remotes(ctx)
			if err != nil {
				return replica.Remotes{}, err
			}

			out := replica.Remotes{Source: list[0].Client, Peers: map[string]replica.Remote{}}
			for _, peer := range list[1:] {
				out.Peers[peer.Name] = peer.Client
			}

			return out, nil
		},
	})
	if err != nil {
		return fmt.Errorf("instance: %w", err)
	}

	n.run = f.Run

	return nil
}

// ReadOnly reports whether the instance is a cache.
func (n *Node) ReadOnly() bool { return n.cfg.ReadOnly() }

// Run records or follows changes until ctx is done. Without a role it returns
// at once.
func (n *Node) Run(ctx context.Context) {
	if n.run != nil {
		n.run(ctx)
	}
}

// Handler serves the log to the other instances at Path. It checks the
// requests itself, so it goes outside the service's authentication. It holds
// them up to 30 s and lifts the server's timeouts for that; middleware must not
// add its own. Nil without a role.
func (n *Node) Handler() http.Handler {
	if n.handler == nil {
		return nil
	}

	return http.StripPrefix(Path, withoutDeadlines(n.handler))
}

// withoutDeadlines lifts http.Server's ReadTimeout and WriteTimeout, which are
// meant for the service's short requests: waiting for changes and sending a
// snapshot over a slow link take longer.
func withoutDeadlines(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c := http.NewResponseController(w)
		// Not every ResponseWriter has deadlines, such as a test's.
		_ = c.SetReadDeadline(time.Time{})
		_ = c.SetWriteDeadline(time.Time{})

		next.ServeHTTP(w, r)
	})
}

// StatusFields returns how far the instance is, for health.Status.With, so the
// lag of a cache can be monitored. Nil without a role.
func (n *Node) StatusFields(ctx context.Context) any {
	if n.store == nil {
		return nil
	}

	st, err := n.store.Status(ctx)
	if err != nil {
		n.opts.Log.WarnContext(ctx, "reading the replication status", "error", err)
		return nil
	}

	return st
}

// Remote is an instance a cache gets data and files from.
type Remote struct {
	Name   string
	Client *replica.Client
}

// Remotes returns the cloud, then the other caches. While the list of caches
// is not available it is the cloud only.
func (n *Node) Remotes(ctx context.Context) ([]Remote, error) {
	cloud, err := n.client(n.cfg.CloudURL, n.cfg.CloudServerID)
	if err != nil {
		return nil, err
	}

	out := []Remote{{Name: "cloud", Client: cloud}}

	list, err := n.directory.instances(ctx)
	if err != nil {
		return out, nil //nolint:nilerr // logged there; the cloud may well be reachable
	}

	for i := range list {
		in := &list[i]

		origin := n.opts.URL(in)
		if origin == "" || in.ServerID == "" || in.ServerID == n.id.String() {
			continue
		}

		// One that cannot be asked, e.g. at an http:// URL, must not keep
		// the cache from the others.
		if c, err := n.client(origin, in.ServerID); err == nil {
			out = append(out, Remote{Name: in.Name, Client: c})
		}
	}

	return out, nil
}

func (n *Node) client(origin, serverID string) (*replica.Client, error) {
	c, err := replica.NewClient(replica.ClientOptions{
		BaseURL: strings.TrimRight(origin, "/") + Path, RemoteID: serverID,
		ID: n.id.String(), Key: n.key, AllowHTTP: n.cfg.AllowHTTP,
	})
	if err != nil {
		return nil, fmt.Errorf("instance %s: %w", serverID, err)
	}

	return c, nil
}

// ProblemReadOnly is the problem type of a write a cache refuses.
const ProblemReadOnly = "urn:universam:problem:read-only-instance"

// RefuseWrites answers every request but GET, HEAD and OPTIONS with 403,
// except those allowed says only read. A cache's service puts it before its
// routes, so a new one is read-only without further ado. allowed may be nil.
func RefuseWrites(next http.Handler, allowed func(r *http.Request) bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
			next.ServeHTTP(w, r)
			return
		}

		if allowed != nil && allowed(r) {
			next.ServeHTTP(w, r)
			return
		}

		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(http.StatusForbidden)

		const detail = "This instance is a read-only cache. Make changes at the cloud."
		// error is what the clients of the older routes read.
		_ = json.NewEncoder(w).Encode(map[string]any{
			"type": ProblemReadOnly, "title": "Read-only instance", "status": http.StatusForbidden, "detail": detail, "error": detail,
		})
	})
}
