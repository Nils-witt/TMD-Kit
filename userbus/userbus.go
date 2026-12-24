// Package userbus shares changes of users between the TMD services over
// RabbitMQ. The API, whose LDAP sync is the source of truth for users,
// publishes them; every service consumes them, today to revoke the static
// API and MCP tokens of a disabled user (see tokens.RevokeOwner).
//
// Every message goes through one durable fanout exchange (DefaultExchange).
// Each service consumes from its own durable queue bound to it
// ("tmd.users.<service>"), shared by its instances, so the broker keeps the
// events published while a service is down until it is back.
//
// A message is the JSON of an Event, e.g.
//
//	{"type":"user.disabled","sub":"<entryUUID>","at":"2026-12-07T12:00:00Z"}
//
// pinned by contract_test.go. Consumers ignore event types they don't know,
// so new types can be added without a new version.
package userbus

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/google/uuid"
	amqp "github.com/rabbitmq/amqp091-go"

	"nilswitt.dev/tmd-kit/internal/fanout"
)

// DefaultExchange is the fanout exchange every service shares.
const DefaultExchange = "tmd.users"

// TypeUserDisabled is the type of the event for a user disabled or deleted
// in the directory. Its Sub is the user's OIDC subject (the LDAP entryUUID).
const TypeUserDisabled = "user.disabled"

// ErrUnavailable is returned by Publish while the bus has no connection.
var ErrUnavailable = fanout.ErrUnavailable

// ErrInvalid marks an event a Handler rejects for good: the message is
// dropped instead of delivered again.
var ErrInvalid = errors.New("userbus: invalid event")

// Event is a change of a user, the message on the wire.
type Event struct {
	Type string `json:"type"`
	// Sub is the user's OIDC subject.
	Sub string `json:"sub"`
	// At is when the change happened, in whole seconds.
	At time.Time `json:"at"`
}

// Encode returns the message of e.
func Encode(e Event) ([]byte, error) {
	if e.Type == "" || e.Sub == "" {
		return nil, fmt.Errorf("%w: an event needs a type and a sub", ErrInvalid)
	}

	e.At = e.At.UTC().Truncate(time.Second)

	b, err := json.Marshal(e)
	if err != nil {
		return nil, fmt.Errorf("encoding user event: %w", err)
	}

	return b, nil
}

// Decode reads a message. One without a type or sub wraps ErrInvalid.
func Decode(body []byte) (Event, error) {
	var e Event
	if err := json.Unmarshal(body, &e); err != nil {
		return Event{}, fmt.Errorf("%w: %w", ErrInvalid, err)
	}

	if e.Type == "" || e.Sub == "" {
		return Event{}, fmt.Errorf("%w: no type or sub", ErrInvalid)
	}

	return e, nil
}

// Options configures a Bus.
type Options struct {
	// URL is amqp://user:pass@host:5672/vhost or amqps://… for TLS.
	URL string
	// Exchange defaults to DefaultExchange.
	Exchange string
	// Queue is this service's own, e.g. "tmd.users.tiles". Empty for a
	// service that only publishes: Run then only keeps the connection.
	Queue string
	// Origin names this service in what it publishes, e.g. "api".
	Origin string
	// Name names the connection in the broker's management UI.
	Name string
	Log  *slog.Logger
}

// Handler handles an event. An error wrapping ErrInvalid drops the message;
// any other error has it delivered again, so a handler must be idempotent.
type Handler func(ctx context.Context, e Event) error

// Bus publishes user events and hands the received ones to a Handler.
type Bus struct {
	origin string
	bus    *fanout.Bus
}

// New creates a Bus; Run connects it.
func New(opts Options) *Bus {
	if opts.Exchange == "" {
		opts.Exchange = DefaultExchange
	}

	return &Bus{origin: opts.Origin, bus: fanout.New(fanout.Options{
		URL: opts.URL, Exchange: opts.Exchange, Queue: opts.Queue, Name: opts.Name, What: "user event", Log: opts.Log,
	})}
}

// Connected reports whether the bus is connected to the broker.
func (b *Bus) Connected() bool { return b.bus.Connected() }

// Publish sends e and returns once the broker confirmed it. Without a
// connection it fails with ErrUnavailable at once: the caller keeps the
// event to publish it again.
func (b *Bus) Publish(ctx context.Context, e Event) error {
	body, err := Encode(e)
	if err != nil {
		return err
	}

	id, err := uuid.NewV7()
	if err != nil {
		return fmt.Errorf("user event id: %w", err)
	}

	return b.bus.Publish(ctx, amqp.Publishing{
		ContentType: "application/json", DeliveryMode: amqp.Persistent, MessageId: id.String(),
		Type: e.Type, Timestamp: time.Now().UTC(), AppId: b.origin, Body: body,
	})
}

// PublishUserDisabled publishes that the user sub was disabled at.
func (b *Bus) PublishUserDisabled(ctx context.Context, sub string, at time.Time) error {
	return b.Publish(ctx, Event{Type: TypeUserDisabled, Sub: sub, At: at})
}

// Run connects to the broker and hands every received event to handle until
// ctx is done, reconnecting with backoff when the connection is lost. It is
// meant to run in its own goroutine.
func (b *Bus) Run(ctx context.Context, handle Handler) {
	b.bus.Run(ctx, func(ctx context.Context, d amqp.Delivery) error {
		e, err := Decode(d.Body)
		if err == nil {
			err = handle(ctx, e)
		}

		if errors.Is(err, ErrInvalid) {
			return fmt.Errorf("%w: %w", fanout.ErrDrop, err)
		}

		return err
	})
}

// OwnerRevoker revokes every static token of an owner (tokens.Store).
type OwnerRevoker interface {
	RevokeOwner(ctx context.Context, owner string) (int64, error)
}

// RevokeTokens returns the Handler of a service that revokes the static API
// and MCP tokens of a disabled user, and ignores other events.
func RevokeTokens(r OwnerRevoker, log *slog.Logger) Handler {
	if log == nil {
		log = slog.Default()
	}

	return func(ctx context.Context, e Event) error {
		if e.Type != TypeUserDisabled {
			return nil
		}

		n, err := r.RevokeOwner(ctx, e.Sub)
		if err != nil {
			return fmt.Errorf("revoking the tokens of a disabled user: %w", err)
		}

		if n > 0 {
			log.InfoContext(ctx, "revoked the tokens of a disabled user", "sub", e.Sub, "tokens", n)
		}

		return nil
	}
}

// UserDisabler keeps a user from signing in with a client certificate.
type UserDisabler interface {
	// DisableUser disables the user of the OIDC subject, known or not, from
	// the time at on: until they sign in with a token issued after it.
	DisableUser(ctx context.Context, subject string, at time.Time) error
}

// DisableUsers returns the Handler of a service that finds the accounts of
// client certificates (proxyauth) in its own list of users: it disables a
// disabled user there, and then hands every event to next.
func DisableUsers(d UserDisabler, next Handler) Handler {
	return func(ctx context.Context, e Event) error {
		if e.Type == TypeUserDisabled {
			if err := d.DisableUser(ctx, e.Sub, e.At); err != nil {
				return fmt.Errorf("disabling a user: %w", err)
			}
		}

		return next(ctx, e)
	}
}
