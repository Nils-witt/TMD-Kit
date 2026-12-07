package servicebus

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"nilswitt.dev/tmd-kit/internal/testutil"
)

// TestBrokerRoundTrip runs a provider and consumers against a real broker:
// discovery, an issued token, a refused one, a forged announcement and an
// unanswered request.
func TestBrokerRoundTrip(t *testing.T) {
	t.Parallel()

	url := testutil.AMQPURL(t)

	// A unique service name keeps parallel runs on one broker apart.
	service := "test" + strconv.FormatInt(time.Now().UnixNano(), 36)

	provider, err := New(Options{URL: url, Secret: testSecret, Name: "provider", Self: Announcement{Service: service, InstanceID: "p1", URL: "http://provider"}})
	if err != nil {
		t.Fatal(err)
	}

	provider.ServeTokens(func(_ context.Context, req TokenRequest) (string, time.Time, error) {
		if req.Client != testClient {
			return "", time.Time{}, errors.New("not allowed")
		}

		return "asv_" + req.ClientInstance, time.Now().Add(time.Hour), nil
	})

	consumer, err := New(Options{URL: url, Secret: testSecret, Name: "consumer", Self: Announcement{Service: testClient, InstanceID: "c1"}})
	if err != nil {
		t.Fatal(err)
	}

	var (
		mu   sync.Mutex
		seen []Announcement
	)

	consumer.Watch(service, func(a Announcement) {
		mu.Lock()
		defer mu.Unlock()

		seen = append(seen, a)
	})

	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)

	go provider.Run(ctx)

	waitUntil(t, provider.Connected)

	go consumer.Run(ctx)

	// The consumer's discover makes the provider announce at once.
	waitUntil(t, func() bool {
		mu.Lock()
		defer mu.Unlock()

		return len(seen) > 0
	})

	mu.Lock()
	a := seen[0]
	mu.Unlock()

	if a.URL != "http://provider" || !a.IssuesTokens {
		t.Errorf("announcement = %+v", a)
	}

	token, expires, err := consumer.RequestToken(ctx, service)
	if err != nil || token != "asv_c1" || expires.IsZero() {
		t.Fatalf("RequestToken = %q, %v, %v", token, expires, err)
	}

	// The provider refuses a client it does not know.
	intruder, err := New(Options{URL: url, Secret: testSecret, Name: "intruder", Self: Announcement{Service: "intruder", InstanceID: "i1"}})
	if err != nil {
		t.Fatal(err)
	}

	go intruder.Run(ctx)

	waitUntil(t, intruder.Connected)

	if _, _, err := intruder.RequestToken(ctx, service); err == nil || !strings.Contains(err.Error(), "not allowed") {
		t.Errorf("refused RequestToken = %v, want the provider's refusal", err)
	}

	// Messages signed with another secret are dropped: the forger's
	// announcement reaches no watcher and its token request no answer.
	forger, err := New(Options{
		URL: url, Secret: []byte("ffffffffffffffffffffffffffffffff"), Name: "forger",
		Self: Announcement{Service: service, InstanceID: "f1", URL: "http://forged"},
	})
	if err != nil {
		t.Fatal(err)
	}

	go forger.Run(ctx)

	waitUntil(t, forger.Connected)

	short, cancelShort := context.WithTimeout(ctx, 500*time.Millisecond)
	defer cancelShort()

	if _, _, err := forger.RequestToken(short, service); !errors.Is(err, ErrNoReply) {
		t.Errorf("forged RequestToken = %v, want ErrNoReply", err)
	}

	mu.Lock()
	for _, a := range seen {
		if a.URL == "http://forged" {
			t.Errorf("forged announcement delivered: %+v", a)
		}
	}
	mu.Unlock()

	// Nobody serves tokens of an unknown service.
	short2, cancelShort2 := context.WithTimeout(ctx, 500*time.Millisecond)
	defer cancelShort2()

	if _, _, err := consumer.RequestToken(short2, "nobody"); !errors.Is(err, ErrNoReply) {
		t.Errorf("unanswered RequestToken = %v, want ErrNoReply", err)
	}

	// Run returns once its context is done.
	stopped := make(chan struct{})
	runCtx, stop := context.WithCancel(ctx)

	go func() {
		intruder.Run(runCtx)
		close(stopped)
	}()

	stop()

	select {
	case <-stopped:
	case <-time.After(10 * time.Second):
		t.Error("Run did not return after its context was done")
	}
}

// TestRunUnreachableBroker keeps retrying a broker it cannot reach until
// its context is done.
func TestRunUnreachableBroker(t *testing.T) {
	t.Parallel()

	b, err := New(Options{URL: "amqp://guest:guest@127.0.0.1:1/", Secret: testSecret, Self: Announcement{Service: "api", InstanceID: "a1"}}) //nolint:gosec // G101: RabbitMQ's well-known default login, a fixture
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()

	b.Run(ctx)

	if b.Connected() {
		t.Error("connected to an unreachable broker")
	}
}

func waitUntil(t *testing.T, cond func() bool) {
	t.Helper()
	testutil.Eventually(t, 15*time.Second, "the condition", cond)
}
