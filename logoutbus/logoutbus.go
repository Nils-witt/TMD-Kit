// Package logoutbus shares sign-outs at the OpenID provider between the
// services over RabbitMQ.
//
// Every service publishes the back-channel logouts it receives to one
// durable fanout exchange (DefaultExchange) and consumes them from its own
// durable queue bound to it ("oidc.logout.<service>", e.g. "oidc.logout.api"). The instances of a
// service share its queue, so each logout is handled once per service, and
// the broker keeps the logouts announced while a service is down until it
// is back. The instances learn of a logout another one handled from their
// shared database.
//
// A message is JSON (see Message) with schema_version 1, pinned by
// contract_test.go. Fields may be added; removing or changing one needs a
// new schema_version, and consumers reject versions they do not know.
package logoutbus

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"time"

	amqp "github.com/rabbitmq/amqp091-go"

	"nilswitt.dev/tmd-kit/internal/fanout"
	"nilswitt.dev/tmd-kit/logout"
)

// SchemaVersion is the version of Message this package writes and reads.
const SchemaVersion = 1

// MessageType is the AMQP type property of a logout message.
const MessageType = "oidc.backchannel_logout"

// DefaultExchange is the fanout exchange every service shares.
const DefaultExchange = "oidc.logout"

// Message is a logout on the wire.
type Message struct {
	SchemaVersion int    `json:"schema_version"`
	ID            string `json:"id"`
	Issuer        string `json:"issuer"`
	Subject       string `json:"subject,omitempty"`
	SID           string `json:"sid,omitempty"`
	// IssuedAt is the logout token's iat.
	IssuedAt time.Time `json:"issued_at"`
	// Origin is the service that received the logout token.
	Origin string `json:"origin"`
}

// Encode returns l as a Message.
func Encode(l logout.Logout) ([]byte, error) {
	b, err := json.Marshal(Message{
		SchemaVersion: SchemaVersion, ID: l.ID, Issuer: l.Issuer, Subject: l.Subject, SID: l.SID,
		IssuedAt: l.IssuedAt.UTC(), Origin: l.Origin,
	})
	if err != nil {
		return nil, fmt.Errorf("encoding logout: %w", err)
	}

	return b, nil
}

// Decode reads a Message. A version it does not know is an error.
func Decode(body []byte) (logout.Logout, error) {
	var m Message
	if err := json.Unmarshal(body, &m); err != nil {
		return logout.Logout{}, fmt.Errorf("decoding logout: %w", err)
	}

	if m.SchemaVersion != SchemaVersion {
		return logout.Logout{}, fmt.Errorf("unsupported logout schema_version %d", m.SchemaVersion)
	}

	return logout.Logout{
		ID: m.ID, Issuer: m.Issuer, Subject: m.Subject, SID: m.SID, IssuedAt: m.IssuedAt, Origin: m.Origin,
	}, nil
}

// Options configures a Bus.
type Options struct {
	// URL is amqp://user:pass@host:5672/vhost or amqps://… for TLS.
	URL string
	// Exchange defaults to DefaultExchange.
	Exchange string
	// Queue is this service's own, e.g. "oidc.logout.api".
	Queue string
	// Name names the connection in the broker's management UI.
	Name string
	Log  *slog.Logger
}

// Handler applies a received logout. An error wrapping logout.ErrInvalid
// drops the message; any other error has it delivered again.
type Handler func(ctx context.Context, l logout.Logout) error

// Bus publishes logouts and hands the received ones to a Handler. It
// implements logout.Broadcaster.
type Bus struct {
	bus *fanout.Bus
}

var _ logout.Broadcaster = (*Bus)(nil)

// New creates a Bus; Run connects it.
func New(opts Options) *Bus {
	if opts.Exchange == "" {
		opts.Exchange = DefaultExchange
	}

	return &Bus{bus: fanout.New(fanout.Options{
		URL: opts.URL, Exchange: opts.Exchange, Queue: opts.Queue, Name: opts.Name, What: "logout", Log: opts.Log,
	})}
}

// Connected reports whether the bus is connected to the broker.
func (b *Bus) Connected() bool { return b.bus.Connected() }

// Publish sends l and returns once the broker confirmed it. Without a
// connection it fails with logout.ErrBrokerUnavailable at once.
func (b *Bus) Publish(ctx context.Context, l logout.Logout) error {
	body, err := Encode(l)
	if err != nil {
		return err
	}

	err = b.bus.Publish(ctx, amqp.Publishing{
		ContentType: "application/json", DeliveryMode: amqp.Persistent, MessageId: l.ID,
		Type: MessageType, Timestamp: time.Now().UTC(), AppId: l.Origin, Body: body,
	})
	if errors.Is(err, fanout.ErrUnavailable) {
		return logout.ErrBrokerUnavailable
	}

	return err
}

// Run connects to the broker, declares the exchange and queue, and hands
// every received logout to handle until ctx is done, reconnecting with
// backoff when the connection is lost. It is meant to run in its own
// goroutine.
func (b *Bus) Run(ctx context.Context, handle Handler) {
	b.bus.Run(ctx, func(ctx context.Context, d amqp.Delivery) error {
		l, err := Decode(d.Body)
		if err == nil {
			err = handle(ctx, l)
		}

		if err != nil && (errors.Is(err, logout.ErrInvalid) || l.ID == "") {
			return fmt.Errorf("%w: %w", fanout.ErrDrop, err)
		}

		return err
	})
}
