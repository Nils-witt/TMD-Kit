package userbus_test

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"testing"
	"time"

	amqp "github.com/rabbitmq/amqp091-go"

	"nilswitt.dev/tmd-kit/internal/testutil"
	"nilswitt.dev/tmd-kit/userbus"
)

const (
	origin       = "api"
	testSub      = "3f2b1c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d"
	goldenAt     = "2026-12-07T12:00:00Z"
	goldenUserEv = `{"type":"user.disabled","sub":"` + testSub + `","at":"` + goldenAt + `"}`
)

var goldenTime = time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)

// TestContract_Golden pins the tmd.users wire format of the plan (D47).
func TestContract_Golden(t *testing.T) {
	t.Parallel()

	if userbus.DefaultExchange != "tmd.users" || userbus.TypeUserDisabled != "user.disabled" {
		t.Errorf("DefaultExchange %q, TypeUserDisabled %q changed", userbus.DefaultExchange, userbus.TypeUserDisabled)
	}

	// Sub-second precision and the local zone are dropped: "at" is RFC 3339
	// in whole seconds, UTC.
	at := goldenTime.Add(400 * time.Millisecond).In(time.FixedZone("CET", 3600))

	body, err := userbus.Encode(userbus.Event{Type: userbus.TypeUserDisabled, Sub: testSub, At: at})
	if err != nil || string(body) != goldenUserEv {
		t.Errorf("Encode\n got %s (%v)\nwant %s", body, err, goldenUserEv)
	}

	got, err := userbus.Decode([]byte(goldenUserEv))
	if want := (userbus.Event{Type: userbus.TypeUserDisabled, Sub: testSub, At: goldenTime}); err != nil || got != want {
		t.Errorf("Decode = %+v, %v; want %+v", got, err, want)
	}
}

func TestDecode_Rejects(t *testing.T) {
	t.Parallel()

	for name, body := range map[string]string{
		"not json": `nope`,
		"no sub":   `{"type":"user.disabled","at":"` + goldenAt + `"}`,
		"no type":  `{"sub":"x","at":"` + goldenAt + `"}`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if _, err := userbus.Decode([]byte(body)); !errors.Is(err, userbus.ErrInvalid) {
				t.Errorf("err = %v, want ErrInvalid", err)
			}
		})
	}
}

type fakeRevoker struct {
	mu      sync.Mutex
	revoked []string
	err     error
}

func (f *fakeRevoker) RevokeOwner(_ context.Context, owner string) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	if f.err != nil {
		return 0, f.err
	}

	f.revoked = append(f.revoked, owner)

	return 1, nil
}

func (f *fakeRevoker) owners() []string {
	f.mu.Lock()
	defer f.mu.Unlock()

	return append([]string(nil), f.revoked...)
}

func TestRevokeTokens(t *testing.T) {
	t.Parallel()

	r := &fakeRevoker{}
	h := userbus.RevokeTokens(r, slog.New(slog.DiscardHandler))

	if err := h(t.Context(), userbus.Event{Type: "user.renamed", Sub: "x"}); err != nil {
		t.Errorf("an unknown event type failed: %v", err)
	}

	if err := h(t.Context(), userbus.Event{Type: userbus.TypeUserDisabled, Sub: testSub}); err != nil {
		t.Fatal(err)
	}

	if got := r.owners(); len(got) != 1 || got[0] != testSub {
		t.Errorf("revoked %v, want [%s]", got, testSub)
	}

	r.err = errors.New("db down")
	if err := h(t.Context(), userbus.Event{Type: userbus.TypeUserDisabled, Sub: testSub}); err == nil || errors.Is(err, userbus.ErrInvalid) {
		t.Errorf("err = %v, want a retryable error", err)
	}
}

func TestPublishWithoutConnection(t *testing.T) {
	t.Parallel()

	b := userbus.New(userbus.Options{Origin: origin})
	if err := b.PublishUserDisabled(t.Context(), testSub, goldenTime); !errors.Is(err, userbus.ErrUnavailable) {
		t.Errorf("err = %v, want ErrUnavailable", err)
	}
}

// TestBroker has a publish-only bus (the API's) reach the queues of two
// services, with the message properties another implementation sees, and
// drops a malformed message instead of blocking a queue.
func TestBroker(t *testing.T) {
	t.Parallel()

	url := testutil.AMQPURL(t)
	log := slog.New(slog.DiscardHandler)
	exchange := "test.users." + time.Now().Format("150405.000000000")

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	api := userbus.New(userbus.Options{URL: url, Exchange: exchange, Origin: origin, Name: origin, Log: log})
	go api.Run(ctx, nil)

	revokers := map[string]*fakeRevoker{"tiles": {}, "units": {}}
	for service, r := range revokers {
		b := userbus.New(userbus.Options{URL: url, Exchange: exchange, Queue: exchange + "." + service, Name: service, Log: log})
		go b.Run(ctx, userbus.RevokeTokens(r, log))

		testutil.Eventually(t, 30*time.Second, service+" to connect", b.Connected)
	}

	testutil.Eventually(t, 30*time.Second, "api to connect", api.Connected)

	raw, deliveries := tap(t, url, exchange)

	if err := raw.PublishWithContext(ctx, exchange, "", false, false, amqp.Publishing{Body: []byte(`{"type":"user.disabled"}`)}); err != nil {
		t.Fatal(err)
	}

	if err := api.PublishUserDisabled(ctx, testSub, goldenTime); err != nil {
		t.Fatal(err)
	}

	for service, r := range revokers {
		testutil.Eventually(t, 10*time.Second, service+" to revoke", func() bool { return len(r.owners()) == 1 })

		if got := r.owners(); got[0] != testSub {
			t.Errorf("%s revoked %v", service, got)
		}
	}

	for d := range deliveries {
		if d.AppId != origin {
			continue // the malformed one
		}

		if d.ContentType != "application/json" || d.DeliveryMode != amqp.Persistent || d.Type != userbus.TypeUserDisabled ||
			d.MessageId == "" || string(d.Body) != goldenUserEv {
			t.Errorf("published %+v with body %s", d, d.Body)
		}

		break
	}
}

// tap binds a throwaway queue to exchange, which must be a durable fanout,
// and returns a channel to publish on and the queue's deliveries.
func tap(t *testing.T, url, exchange string) (*amqp.Channel, <-chan amqp.Delivery) {
	t.Helper()

	conn, err := amqp.Dial(url)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = conn.Close() })

	ch, err := conn.Channel()
	if err != nil {
		t.Fatal(err)
	}

	if err := ch.ExchangeDeclare(exchange, amqp.ExchangeFanout, true, false, false, false, nil); err != nil {
		t.Fatalf("exchange is not a durable fanout: %v", err)
	}

	q, err := ch.QueueDeclare("", false, true, true, false, nil)
	if err != nil {
		t.Fatal(err)
	}

	if err := ch.QueueBind(q.Name, "", exchange, false, nil); err != nil {
		t.Fatal(err)
	}

	deliveries, err := ch.ConsumeWithContext(t.Context(), q.Name, "", true, false, false, false, nil)
	if err != nil {
		t.Fatal(err)
	}

	return ch, deliveries
}
