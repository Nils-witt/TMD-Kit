package logoutbus_test

import (
	"context"
	"log/slog"
	"testing"
	"time"

	amqp "github.com/rabbitmq/amqp091-go"

	"nilswitt.dev/tmd-kit/logout"
	"nilswitt.dev/tmd-kit/logoutbus"
)

// The golden messages pin the oidc.logout wire format that every TMD service
// speaks; they are what the services wrote before this package existed. A
// failure here means a change older services can't read: bump
// SchemaVersion instead.

var goldenLogouts = []struct {
	name   string
	body   string
	logout logout.Logout
}{
	{
		name: "by subject and sid",
		body: `{"schema_version":1,"id":"5f0c7d4e-1b2a-4c3d-8e9f-0a1b2c3d4e5f","issuer":"https://idp.example/application/o/tmd/","subject":"alice-sub","sid":"s1","issued_at":"2026-12-07T12:00:00Z","origin":"tiles"}`,
		logout: logout.Logout{
			ID: "5f0c7d4e-1b2a-4c3d-8e9f-0a1b2c3d4e5f", Issuer: "https://idp.example/application/o/tmd/",
			Subject: "alice-sub", SID: "s1", IssuedAt: time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC), Origin: "tiles",
		},
	},
	{
		name: "by sid only",
		body: `{"schema_version":1,"id":"l2","issuer":"https://idp.example/","sid":"s2","issued_at":"2026-12-07T12:00:00.5Z","origin":"api"}`,
		logout: logout.Logout{
			ID: "l2", Issuer: "https://idp.example/", SID: "s2",
			IssuedAt: time.Date(2026, 12, 7, 12, 0, 0, 500_000_000, time.UTC), Origin: "api",
		},
	},
}

func TestContract_Constants(t *testing.T) {
	t.Parallel()

	if logoutbus.SchemaVersion != 1 || logoutbus.MessageType != "oidc.backchannel_logout" || logoutbus.DefaultExchange != "oidc.logout" {
		t.Errorf("SchemaVersion %d, MessageType %q, DefaultExchange %q changed",
			logoutbus.SchemaVersion, logoutbus.MessageType, logoutbus.DefaultExchange)
	}
}

func TestContract_Golden(t *testing.T) {
	t.Parallel()

	for _, g := range goldenLogouts {
		t.Run(g.name, func(t *testing.T) {
			t.Parallel()

			got, err := logoutbus.Decode([]byte(g.body))
			if err != nil || got != g.logout {
				t.Errorf("Decode = %+v, %v; want %+v", got, err, g.logout)
			}

			body, err := logoutbus.Encode(g.logout)
			if err != nil || string(body) != g.body {
				t.Errorf("Encode\n got %s (%v)\nwant %s", body, err, g.body)
			}
		})
	}
}

// TestContract_Broker checks the AMQP side against a real broker: a durable
// fanout exchange, and persistent JSON messages carrying the logout's ID,
// the message type and the origin, both ways.
func TestContract_Broker(t *testing.T) {
	t.Parallel()

	url := brokerURL(t)
	ctx, cancel := context.WithCancel(t.Context())

	defer cancel()

	const exchange = "contract.oidc.logout"

	received := make(chan logout.Logout, 1)
	b := logoutbus.New(logoutbus.Options{
		URL: url, Exchange: exchange, Queue: exchange + ".kit", Name: "kit", Log: slog.New(slog.DiscardHandler),
	})

	go b.Run(ctx, func(_ context.Context, l logout.Logout) error { received <- l; return nil })

	waitConnected(t, b)

	ch := rawChannel(t, url)

	// Declaring it with the same arguments fails if the bus declared it
	// otherwise: a durable fanout exchange is what the services share.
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

	g := goldenLogouts[0]
	if err := b.Publish(ctx, g.logout); err != nil {
		t.Fatal(err)
	}

	d := nextDelivery(t, ch, q.Name)
	if d.ContentType != "application/json" || d.DeliveryMode != amqp.Persistent || d.Type != logoutbus.MessageType ||
		d.MessageId != g.logout.ID || d.AppId != g.logout.Origin || string(d.Body) != g.body {
		t.Errorf("published %+v with body %s", d, d.Body)
	}

	// What another service publishes reaches the bus's handler.
	other := goldenLogouts[1]
	if err := ch.PublishWithContext(ctx, exchange, "", false, false, amqp.Publishing{
		ContentType: "application/json", DeliveryMode: amqp.Persistent, MessageId: other.logout.ID,
		Type: logoutbus.MessageType, AppId: other.logout.Origin, Body: []byte(other.body),
	}); err != nil {
		t.Fatal(err)
	}

	for {
		select {
		case got := <-received:
			if got.ID == g.logout.ID {
				continue // the bus's own message, through its own queue
			}

			if got != other.logout {
				t.Errorf("received %+v, want %+v", got, other.logout)
			}

			return
		case <-time.After(10 * time.Second):
			t.Fatal("the bus received nothing")
		}
	}
}
