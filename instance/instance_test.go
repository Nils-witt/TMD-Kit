package instance

import (
	"context"
	"crypto/rsa"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"nilswitt.dev/tmd-kit/internal/testutil"
	"nilswitt.dev/tmd-kit/replica"
	"nilswitt.dev/tmd-kit/serverid"
	"nilswitt.dev/tmd-kit/serverkey"
)

const (
	syncTimeout = 30 * time.Second
	unitsPath   = "/units"
)

// stack is a stack with an API that only has the list of instances.
type stack struct {
	keys, id, public string
	api              *httptest.Server
	// units serves the Node, once it is open.
	units   *httptest.Server
	commits atomic.Int64
	handler atomic.Pointer[http.Handler]
}

func newStack(t *testing.T, list func() []replica.Instance) *stack {
	t.Helper()

	s := &stack{keys: t.TempDir()}

	id, _, err := serverid.EnsureServerUUID(s.keys)
	if err != nil {
		t.Fatal(err)
	}

	key, err := serverkey.EnsureLoadPrivateKey(s.keys)
	if err != nil {
		t.Fatal(err)
	}

	s.id = id.String()
	if s.public, err = serverkey.PublicKeyPEM(key); err != nil {
		t.Fatal(err)
	}

	h, err := replica.NewHandler(nil, replica.HandlerOptions{
		ID:        s.id,
		PublicKey: func(context.Context, string) (*rsa.PublicKey, error) { return nil, errors.New("not used") },
		Directory: &replica.Directory{Key: key, Instances: func(context.Context) ([]replica.Instance, error) { return list(), nil }},
	})
	if err != nil {
		t.Fatal(err)
	}

	s.api = httptest.NewServer(http.StripPrefix(Path, h))
	s.units = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if h := s.handler.Load(); h != nil {
			(*h).ServeHTTP(w, r)
			return
		}

		http.NotFound(w, r)
	}))

	t.Cleanup(s.api.Close)
	t.Cleanup(s.units.Close)

	return s
}

func (s *stack) open(t *testing.T, pool *pgxpool.Pool, cfg Config) *Node {
	t.Helper()

	cfg.KeysDir, cfg.APIURL, cfg.AllowHTTP = s.keys, s.api.URL, true

	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}

	n, err := Open(t.Context(), pool, cfg, Options{
		Service: "units", Schema: "1", Tables: replica.Tables{Replicated: []replica.Table{{Name: "units"}}},
		URL: func(in *replica.Instance) string { return in.UnitsURL },
		OnCommitted: func(ctx context.Context, tables []string) {
			var rows int
			// Not in the transaction: the rows are already visible. Without
			// ctx, as stopping the node may cancel it right after the commit.
			if err := pool.QueryRow(context.WithoutCancel(ctx), "SELECT count(*) FROM units").Scan(&rows); err != nil || rows == 0 || len(tables) != 1 {
				t.Errorf("OnCommitted(%v) sees %d rows, %v", tables, rows, err)
			}

			s.commits.Add(1)
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	h := n.Handler()
	s.handler.Store(&h)

	return n
}

func database(t *testing.T, base *pgxpool.Pool, name string) *pgxpool.Pool {
	t.Helper()

	exec(t, base, "DROP DATABASE IF EXISTS "+name+" WITH (FORCE)")
	exec(t, base, "CREATE DATABASE "+name)

	cfg := base.Config()
	cfg.ConnConfig.Database = name

	pool, err := pgxpool.NewWithConfig(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(pool.Close)
	exec(t, pool, "CREATE TABLE units (id int PRIMARY KEY)")

	return pool
}

func exec(t *testing.T, pool *pgxpool.Pool, sql string) {
	t.Helper()

	if _, err := pool.Exec(t.Context(), sql); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
}

func hasUnits(t *testing.T, pool *pgxpool.Pool, want int) {
	t.Helper()

	testutil.Eventually(t, syncTimeout, "the units to arrive", func() bool {
		var n int

		return pool.QueryRow(t.Context(), "SELECT count(*) FROM units").Scan(&n) == nil && n == want
	})
}

func start(t *testing.T, n *Node) (stop func()) {
	t.Helper()

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})

	go func() { defer close(done); n.Run(ctx) }()

	stop = func() { cancel(); <-done }
	t.Cleanup(stop)

	return stop
}

func TestNode_CachesFollowTheCloudAndEachOther(t *testing.T) {
	t.Parallel()

	base := testutil.PostgresPool(t)

	var a, b *stack

	list := func() []replica.Instance {
		return []replica.Instance{
			{Name: "A", ServerID: a.id, PublicKey: a.public, UnitsURL: a.units.URL},
			{Name: "B", ServerID: b.id, PublicKey: b.public, UnitsURL: b.units.URL},
		}
	}
	cloud := newStack(t, list)
	a, b = newStack(t, list), newStack(t, list)

	cloudDB, aDB, bDB := database(t, base, "node_cloud"), database(t, base, "node_a"), database(t, base, "node_b")
	start(t, cloud.open(t, cloudDB, Config{Role: RoleCloud}))
	exec(t, cloudDB, "INSERT INTO units VALUES (1)")

	public := filepath.Join(t.TempDir(), "cloud.pem")
	if err := os.WriteFile(public, []byte(cloud.public), 0o600); err != nil {
		t.Fatal(err)
	}

	cache := Config{Role: RoleCache, CloudURL: cloud.units.URL, CloudServerID: cloud.id, CloudPublicKeyFile: public}
	nodeA, nodeB := a.open(t, aDB, cache), b.open(t, bDB, cache)

	start(t, nodeA)
	stopB := start(t, nodeB)

	hasUnits(t, aDB, 1)
	hasUnits(t, bDB, 1)
	// The rows are visible a moment before OnCommitted runs.
	testutil.Eventually(t, syncTimeout, "OnCommitted", func() bool { return b.commits.Load() == 1 })
	stopB()

	exec(t, cloudDB, "INSERT INTO units VALUES (2)")
	hasUnits(t, aDB, 2)

	// B comes back without the cloud and gets what it missed from A.
	cloud.units.Close()
	start(t, nodeB)
	hasUnits(t, bDB, 2)

	testutil.Eventually(t, syncTimeout, "OnCommitted", func() bool { return b.commits.Load() >= 2 })

	if st, ok := nodeB.StatusFields(t.Context()).(replica.Status); !ok || st.Role != replica.RoleCache || st.Epoch == "" {
		t.Errorf("StatusFields = %+v", st)
	}
}

func TestOpen_WithoutARoleDoesNothing(t *testing.T) {
	t.Parallel()

	n, err := Open(t.Context(), database(t, testutil.PostgresPool(t), "node_none"), Config{}, Options{})
	if err != nil {
		t.Fatal(err)
	}

	n.Run(t.Context())

	if n.Handler() != nil || n.StatusFields(t.Context()) != nil || n.ReadOnly() {
		t.Error("a node without a role has a part in the replication")
	}
}

type fakeAPI struct {
	list  []replica.Instance
	err   error
	calls int
}

func (f *fakeAPI) Instances(context.Context) ([]replica.Instance, error) {
	f.calls++
	return f.list, f.err
}

func TestDirectory_OutlivesARestartOfTheAPIButNotMore(t *testing.T) {
	t.Parallel()

	api := &fakeAPI{list: []replica.Instance{{Name: "A"}}}
	now := time.Now()
	d := &directory{api: api, log: testLog(t), now: func() time.Time { return now }}

	ask := func(what string, wantErr bool, wantCalls int) {
		t.Helper()

		list, err := d.instances(t.Context())
		if (err != nil) != wantErr || !wantErr && len(list) != 1 {
			t.Errorf("%s: %v, %v", what, list, err)
		}

		if api.calls != wantCalls {
			t.Errorf("%s: asked %d times, want %d", what, api.calls, wantCalls)
		}
	}

	ask("first", false, 1)
	ask("fresh", false, 1)

	api.err = errors.New("down")
	now = now.Add(directoryFresh)

	ask("api down", false, 2)
	ask("just failed", false, 2)

	now = now.Add(directoryStale)

	ask("too old", true, 3)
	ask("still too old", true, 3)

	api.err = nil
	now = now.Add(directoryTimeout)

	ask("api back", false, 4)
}

func TestRefuseWrites(t *testing.T) {
	t.Parallel()

	h := RefuseWrites(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }),
		func(r *http.Request) bool { return r.URL.Path == "/search" })

	for _, tt := range []struct {
		method, path string
		want         int
	}{
		{http.MethodGet, unitsPath, http.StatusNoContent},
		{http.MethodHead, unitsPath, http.StatusNoContent},
		{http.MethodOptions, unitsPath, http.StatusNoContent},
		{http.MethodPost, "/search", http.StatusNoContent},
		{http.MethodPost, unitsPath, http.StatusForbidden},
		{http.MethodPut, unitsPath, http.StatusForbidden},
		{http.MethodDelete, unitsPath, http.StatusForbidden},
		{"PROPFIND", unitsPath, http.StatusForbidden},
	} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), tt.method, tt.path, http.NoBody))

		if rec.Code != tt.want {
			t.Errorf("%s %s = %d, want %d", tt.method, tt.path, rec.Code, tt.want)
		}

		if tt.want == http.StatusForbidden && !strings.Contains(rec.Body.String(), ProblemReadOnly) {
			t.Errorf("%s %s answers %s", tt.method, tt.path, rec.Body)
		}
	}
}

func TestWithoutDeadlines_OutlivesTheTimeoutsOfTheServer(t *testing.T) {
	t.Parallel()

	const timeout = 50 * time.Millisecond

	srv := httptest.NewUnstartedServer(withoutDeadlines(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
			t.Error("the request was cancelled")
		case <-time.After(5 * timeout):
		}

		w.WriteHeader(http.StatusNoContent)
	})))
	srv.Config.ReadTimeout, srv.Config.WriteTimeout = timeout, timeout
	srv.Start()
	t.Cleanup(srv.Close)

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL, http.NoBody)
	if err != nil {
		t.Fatal(err)
	}

	res, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}

	defer func() { _ = res.Body.Close() }()

	if res.StatusCode != http.StatusNoContent {
		t.Errorf("answer %s", res.Status)
	}
}
