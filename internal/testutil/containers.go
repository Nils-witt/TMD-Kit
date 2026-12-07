package testutil

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/testcontainers/testcontainers-go"
	tcpostgres "github.com/testcontainers/testcontainers-go/modules/postgres"
	"github.com/testcontainers/testcontainers-go/wait"
)

// containerStopTimeout bounds the cleanup of a test container.
const containerStopTimeout = 30 * time.Second

// AMQPURL returns TEST_AMQP_URL, e.g. amqp://guest:guest@localhost:5672/,
// or else starts a throwaway RabbitMQ container. The test is skipped with
// -short and when no Docker daemon is available.
func AMQPURL(t *testing.T) string {
	t.Helper()

	if url := os.Getenv("TEST_AMQP_URL"); url != "" {
		return url
	}

	ctr := run(t, "RabbitMQ", func(ctx context.Context) (testcontainers.Container, error) {
		c, err := testcontainers.Run(ctx, "rabbitmq:4-alpine",
			testcontainers.WithExposedPorts("5672/tcp"),
			testcontainers.WithWaitStrategy(wait.ForListeningPort("5672/tcp").WithStartupTimeout(2*time.Minute)),
		)

		return orNil(c, err)
	})

	endpoint, err := ctr.PortEndpoint(t.Context(), "5672/tcp", "")
	if err != nil {
		t.Fatal(err)
	}

	return "amqp://guest:guest@" + endpoint + "/"
}

// PostgresPool returns a pool on an empty database: TEST_POSTGRES_URL, which
// the test then owns and may wipe, or else a throwaway PostgreSQL container.
// The test is skipped with -short and when no Docker daemon is available.
func PostgresPool(t *testing.T) *pgxpool.Pool {
	t.Helper()

	url := os.Getenv("TEST_POSTGRES_URL")
	if url == "" {
		ctr := run(t, "PostgreSQL", func(ctx context.Context) (testcontainers.Container, error) {
			c, err := tcpostgres.Run(ctx, "postgres:17-alpine",
				tcpostgres.WithDatabase("app"), tcpostgres.WithUsername("app"), tcpostgres.WithPassword("app"),
				tcpostgres.BasicWaitStrategies(),
			)

			return orNil(c, err)
		})

		var err error
		if url, err = As[*tcpostgres.PostgresContainer](t, ctr).ConnectionString(t.Context(), "sslmode=disable"); err != nil {
			t.Fatal(err)
		}
	}

	pool, err := pgxpool.New(t.Context(), url)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(pool.Close)

	return pool
}

// run starts a container with start and terminates it when the test ends.
func run(t *testing.T, what string, start func(context.Context) (testcontainers.Container, error)) testcontainers.Container {
	t.Helper()

	if testing.Short() {
		t.Skipf("skipping %s container test in -short mode", what)
	}

	var (
		ctr    testcontainers.Container
		runErr error
	)

	func() {
		defer func() {
			// testcontainers panics when no Docker provider can be found.
			if r := recover(); r != nil {
				t.Skipf("docker not available: %v", r)
			}
		}()

		ctr, runErr = start(t.Context())
	}()

	if runErr != nil {
		if ctr == nil {
			t.Skipf("docker not available: %v", runErr)
		}

		t.Fatal(runErr)
	}

	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), containerStopTimeout)
		defer cancel()

		_ = testcontainers.TerminateContainer(ctr, testcontainers.StopContext(ctx))
	})

	return ctr
}

// orNil turns a nil container pointer into a nil Container, which a typed
// nil in the interface would not be.
func orNil[C interface {
	comparable
	testcontainers.Container
}](c C, err error) (testcontainers.Container, error) {
	var zero C
	if c == zero {
		return nil, err
	}

	return c, err
}

// As returns v as a T, failing the test if it is not one.
func As[T any](tb testing.TB, v any) T {
	tb.Helper()

	t, ok := v.(T)
	if !ok {
		tb.Fatalf("got %T, want %T", v, t)
	}

	return t
}
