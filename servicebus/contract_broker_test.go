package servicebus

import (
	"context"
	"encoding/json"
	"strconv"
	"testing"
	"time"

	amqp "github.com/rabbitmq/amqp091-go"

	"nilswitt.dev/tmd-kit/internal/testutil"
)

// TestContract_Broker checks the AMQP side of tmd.services against a real
// broker, as another service's code sees it: a durable topic exchange,
// announcements on announce.<service> with the service as app ID, and a
// raw, hand-signed discover on discover.<service> answered by an
// announcement.
func TestContract_Broker(t *testing.T) {
	t.Parallel()

	url := testutil.AMQPURL(t)
	service := "contract" + strconv.FormatInt(time.Now().UnixNano(), 36)

	b, err := New(Options{URL: url, Secret: testSecret, Name: "kit", Self: Announcement{Service: service, InstanceID: "i1", URL: "http://x"}})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)

	go b.Run(ctx)

	waitUntil(t, b.Connected)

	conn, err := amqp.Dial(url)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = conn.Close() })

	ch, err := conn.Channel()
	if err != nil {
		t.Fatal(err)
	}

	if err := ch.ExchangeDeclare(Exchange, amqp.ExchangeTopic, true, false, false, false, nil); err != nil {
		t.Fatalf("%s is not a durable topic exchange: %v", Exchange, err)
	}

	q, err := ch.QueueDeclare("", false, true, true, false, nil)
	if err != nil {
		t.Fatal(err)
	}

	if err := ch.QueueBind(q.Name, "announce."+service, Exchange, false, nil); err != nil {
		t.Fatal(err)
	}

	deliveries, err := ch.ConsumeWithContext(ctx, q.Name, "", true, false, false, false, nil)
	if err != nil {
		t.Fatal(err)
	}

	// A discover as any service writes it, signed by the spec alone.
	body := `{"client":"tiles"}`
	ts := time.Now().UTC().Format(time.RFC3339Nano)
	nonce := "d0d1d2d3d4d5d6d7d8d9dadbdcdddedf"
	msg := `{"schema_version":1,"type":"discover","ts":"` + ts + `","nonce":"` + nonce + `","body":` + body +
		`,"mac":"` + specMAC(testSecret, TypeDiscover, ts, nonce, body) + `"}`

	if err := ch.PublishWithContext(ctx, Exchange, "discover."+service, false, false, amqp.Publishing{
		ContentType: "application/json", AppId: testClient, Body: []byte(msg),
	}); err != nil {
		t.Fatal(err)
	}

	select {
	case d := <-deliveries:
		var e envelope
		if err := json.Unmarshal(d.Body, &e); err != nil {
			t.Fatal(err)
		}

		if d.RoutingKey != "announce."+service || d.AppId != service || d.ContentType != "application/json" || e.Type != TypeAnnounce {
			t.Errorf("announcement: key %q, app %q, content type %q, type %q", d.RoutingKey, d.AppId, d.ContentType, e.Type)
		}

		if want := specMAC(testSecret, TypeAnnounce, e.TS.UTC().Format(time.RFC3339Nano), e.Nonce, string(e.Body)); e.MAC != want {
			t.Errorf("announcement MAC %s, want %s by the spec", e.MAC, want)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("no announcement")
	}
}
