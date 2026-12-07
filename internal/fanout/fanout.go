// Package fanout runs a durable RabbitMQ fanout exchange that every TMD
// service publishes to and consumes from its own durable queue, shared by
// the instances of the service. It holds the connection handling of
// logoutbus and userbus; their messages and wire formats are theirs.
package fanout

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	amqp "github.com/rabbitmq/amqp091-go"
)

const (
	minReconnectDelay = time.Second
	maxReconnectDelay = 30 * time.Second
	// retryDelay holds back a message whose handling failed before it is
	// delivered again, so a database outage does not spin.
	retryDelay = 2 * time.Second
	prefetch   = 16
)

// ErrUnavailable is returned by Publish while the bus has no connection.
var ErrUnavailable = errors.New("message broker unavailable")

// ErrDrop marks a message a Handler can never handle, e.g. a malformed one:
// it is dropped instead of delivered again.
var ErrDrop = errors.New("message dropped")

// Options configures a Bus.
type Options struct {
	// URL is amqp://user:pass@host:5672/vhost or amqps://… for TLS.
	URL      string
	Exchange string
	// Queue is this service's own durable queue on Exchange; empty for a
	// service that only publishes.
	Queue string
	// Name names the connection in the broker's management UI.
	Name string
	// What names the messages in errors and logs, e.g. "logout".
	What string
	Log  *slog.Logger
}

// Handler handles a delivered message. An error wrapping ErrDrop drops it;
// any other error has it delivered again.
type Handler func(ctx context.Context, d amqp.Delivery) error

// Bus publishes to the exchange and hands what its queue receives to a
// Handler.
type Bus struct {
	opts Options

	mu sync.Mutex
	// pub is the confirming publisher channel, nil while disconnected.
	pub *amqp.Channel
}

// New creates a Bus; Run connects it.
func New(opts Options) *Bus {
	if opts.Log == nil {
		opts.Log = slog.Default()
	}

	return &Bus{opts: opts}
}

// Connected reports whether the bus is connected to the broker.
func (b *Bus) Connected() bool {
	b.mu.Lock()
	defer b.mu.Unlock()

	return b.pub != nil
}

// Publish sends p and returns once the broker confirmed it. Without a
// connection it fails with ErrUnavailable at once.
func (b *Bus) Publish(ctx context.Context, p amqp.Publishing) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.pub == nil {
		return ErrUnavailable
	}

	confirm, err := b.pub.PublishWithDeferredConfirmWithContext(ctx, b.opts.Exchange, "", false, false, p)
	if err != nil {
		return fmt.Errorf("publishing %s: %w", b.opts.What, err)
	}

	ok, err := confirm.WaitContext(ctx)
	if err != nil {
		return fmt.Errorf("waiting for the broker to confirm a %s: %w", b.opts.What, err)
	}

	if !ok {
		return fmt.Errorf("the broker refused a %s", b.opts.What)
	}

	return nil
}

// Run connects to the broker, declares the exchange and queue, and hands
// every received message to handle until ctx is done, reconnecting with
// backoff when the connection is lost. It is meant to run in its own
// goroutine.
func (b *Bus) Run(ctx context.Context, handle Handler) {
	delay := minReconnectDelay

	for ctx.Err() == nil {
		start := time.Now()

		err := b.session(ctx, handle)
		if ctx.Err() != nil {
			return
		}

		if time.Since(start) > maxReconnectDelay {
			delay = minReconnectDelay // it was up a while: retry soon
		}

		b.opts.Log.WarnContext(ctx, "message broker connection lost", "exchange", b.opts.Exchange, "error", err, "retry_in", delay)

		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}

		delay = min(delay*2, maxReconnectDelay)
	}
}

// session runs one connection until it fails or ctx is done.
func (b *Bus) session(ctx context.Context, handle Handler) error {
	cfg := amqp.Config{Properties: amqp.NewConnectionProperties()}
	cfg.Properties.SetClientConnectionName(b.opts.Name)

	conn, err := amqp.DialConfig(b.opts.URL, cfg)
	if err != nil {
		return fmt.Errorf("connecting: %w", err)
	}

	defer func() { _ = conn.Close() }()

	deliveries, err := b.setup(ctx, conn)
	if err != nil {
		return err
	}
	defer b.setPublisher(nil)

	b.opts.Log.InfoContext(ctx, "message broker connected", "exchange", b.opts.Exchange, "queue", b.opts.Queue)

	closed := conn.NotifyClose(make(chan *amqp.Error, 1))

	for {
		select {
		case <-ctx.Done():
			return nil
		case err := <-closed:
			return fmt.Errorf("connection closed: %w", err)
		case d, ok := <-deliveries:
			if !ok {
				return errors.New("consumer cancelled")
			}

			if err := b.deliver(ctx, d, handle); err != nil {
				return err
			}
		}
	}
}

// setup declares the topology, opens the confirming publisher channel and
// starts consuming.
func (b *Bus) setup(ctx context.Context, conn *amqp.Connection) (<-chan amqp.Delivery, error) {
	ch, err := conn.Channel()
	if err != nil {
		return nil, fmt.Errorf("opening channel: %w", err)
	}

	if err := ch.ExchangeDeclare(b.opts.Exchange, amqp.ExchangeFanout, true, false, false, false, nil); err != nil {
		return nil, fmt.Errorf("declaring exchange %q: %w", b.opts.Exchange, err)
	}

	// A publisher only has no queue. Receiving from the nil channel then
	// blocks, which leaves the session to wait for ctx or a lost
	// connection.
	if b.opts.Queue == "" {
		return nil, b.openPublisher(conn)
	}

	if _, err := ch.QueueDeclare(b.opts.Queue, true, false, false, false, nil); err != nil {
		return nil, fmt.Errorf("declaring queue %q: %w", b.opts.Queue, err)
	}

	if err := ch.QueueBind(b.opts.Queue, "", b.opts.Exchange, false, nil); err != nil {
		return nil, fmt.Errorf("binding queue %q: %w", b.opts.Queue, err)
	}

	if err := ch.Qos(prefetch, 0, false); err != nil {
		return nil, fmt.Errorf("setting prefetch: %w", err)
	}

	deliveries, err := ch.ConsumeWithContext(ctx, b.opts.Queue, b.opts.Name, false, false, false, false, nil)
	if err != nil {
		return nil, fmt.Errorf("consuming %q: %w", b.opts.Queue, err)
	}

	return deliveries, b.openPublisher(conn)
}

// openPublisher opens the confirming channel Publish uses.
func (b *Bus) openPublisher(conn *amqp.Connection) error {
	pub, err := conn.Channel()
	if err != nil {
		return fmt.Errorf("opening publisher channel: %w", err)
	}

	if err := pub.Confirm(false); err != nil {
		return fmt.Errorf("enabling publisher confirms: %w", err)
	}

	b.setPublisher(pub)

	return nil
}

func (b *Bus) setPublisher(pub *amqp.Channel) {
	b.mu.Lock()
	defer b.mu.Unlock()

	b.pub = pub
}

// deliver hands d to handle and acknowledges it. Only a failed
// acknowledgement is returned: the channel is gone then.
func (b *Bus) deliver(ctx context.Context, d amqp.Delivery, handle Handler) error {
	err := handle(ctx, d)

	switch {
	case err == nil:
		return b.ack(d.Ack(false))
	case errors.Is(err, ErrDrop):
		b.opts.Log.WarnContext(ctx, "dropping a message", "what", b.opts.What, "message_id", d.MessageId, "error", err)
		return b.ack(d.Reject(false))
	default:
		b.opts.Log.WarnContext(ctx, "handling a message failed, it is delivered again",
			"what", b.opts.What, "message_id", d.MessageId, "error", err)

		select {
		case <-ctx.Done():
		case <-time.After(retryDelay):
		}

		return b.ack(d.Nack(false, true))
	}
}

func (b *Bus) ack(err error) error {
	if err != nil {
		return fmt.Errorf("acknowledging a %s message: %w", b.opts.What, err)
	}

	return nil
}
