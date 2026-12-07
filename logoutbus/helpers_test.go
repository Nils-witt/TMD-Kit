package logoutbus_test

import (
	"testing"
	"time"

	amqp "github.com/rabbitmq/amqp091-go"

	"nilswitt.dev/tmd-kit/internal/testutil"
)

// brokerURL is testutil.AMQPURL, named for this package's tests.
func brokerURL(t *testing.T) string {
	t.Helper()
	return testutil.AMQPURL(t)
}

// rawChannel opens a plain AMQP channel, as another service's code would.
func rawChannel(t *testing.T, url string) *amqp.Channel {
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

	return ch
}

// nextDelivery waits for the next message on queue.
func nextDelivery(t *testing.T, ch *amqp.Channel, queue string) amqp.Delivery {
	t.Helper()

	deliveries, err := ch.ConsumeWithContext(t.Context(), queue, "", true, false, false, false, nil)
	if err != nil {
		t.Fatal(err)
	}

	select {
	case d := <-deliveries:
		return d
	case <-time.After(10 * time.Second):
		t.Fatal("nothing delivered")
		return amqp.Delivery{}
	}
}
