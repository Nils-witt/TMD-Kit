package servicebus

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"reflect"
	"testing"
	"time"
)

// The golden messages below pin the tmd.services wire format that every
// TMD service speaks. Their MACs and the sealed token were computed outside
// Go (Python's hmac and cryptography packages) from the scheme in the
// package doc, so they hold this package to the protocol rather than to
// itself. A failure here means a change that older services can't read:
// bump SchemaVersion instead.

// goldenTime is the ts of every golden envelope.
var goldenTime = time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)

const goldenRequestNonce = "a0a1a2a3a4a5a6a7a8a9aaabacadaeaf"

//nolint:gosec // G101: a fixture, sealed with the test secret
const goldenSealedToken = "sLGys7S1tre4ubq7gS6r1nrwZ_CGNoeidZ6jAmsdfN1XqKuc3X3b0gSGh-smyQpVySu7VQh4Jtr5zHVUcUl-6rsxZI8hgxyRioHAYFZbaAF04vGJl3k2qeo"

//nolint:gosec // G101: a fixture, issued nowhere
const goldenToken = "tmd_address_api_0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghi"

type goldenMessage struct {
	typ, nonce, body, mac string
	// decoded is what body decodes to.
	decoded any
}

func goldenMessages() []goldenMessage {
	return []goldenMessage{
		{
			typ:   TypeAnnounce,
			nonce: "00112233445566778899aabbccddeeff",
			body:  `{"service":"address","instance_id":"a1","name":"Address A","url":"http://address:8080","version":"v1.0.0","issues_tokens":true}`,
			mac:   "ae539ef2cf335873ac014b82a904fc65f6656eb207a00a3150bd79d99ac1e0bb",
			decoded: &Announcement{
				Service: "address", InstanceID: "a1", Name: "Address A", URL: "http://address:8080",
				Version: "v1.0.0", IssuesTokens: true,
			},
		},
		{
			typ:     TypeDiscover,
			nonce:   "0102030405060708090a0b0c0d0e0f10",
			body:    `{"client":"tiles"}`,
			mac:     "ff6db1eff3a5ecd88620e6bfc90703622655c58cc839042cb30b19cd0afaf0d7",
			decoded: &Discover{Client: testClient},
		},
		{
			typ:     TypeTokenRequest,
			nonce:   goldenRequestNonce,
			body:    `{"client":"tiles","client_instance":"t1"}`,
			mac:     "40ff7aa831cc114f26a56dfa634af23b9802ee08da49fc1869b35f8292fa6583",
			decoded: &TokenRequest{Client: testClient, ClientInstance: "t1"},
		},
		{
			typ:   TypeTokenReply,
			nonce: "c0c1c2c3c4c5c6c7c8c9cacbcccdcecf",
			body:  `{"request_nonce":"` + goldenRequestNonce + `","sealed_token":"` + goldenSealedToken + `","expires_at":"2027-01-06T12:00:00Z"}`,
			mac:   "b8f26cd61097ca4dec14ee31cfd62b5a7abaa723f2cecbafcd586890236c8ab6",
			decoded: &TokenReply{
				RequestNonce: goldenRequestNonce, SealedToken: goldenSealedToken,
				ExpiresAt: time.Date(2027, 1, 6, 12, 0, 0, 0, time.UTC),
			},
		},
	}
}

func (g goldenMessage) envelope() []byte {
	return fmt.Appendf(nil, `{"schema_version":1,"type":%q,"ts":"2026-12-07T12:00:00Z","nonce":%q,"body":%s,"mac":%q}`,
		g.typ, g.nonce, g.body, g.mac)
}

func TestContract_Constants(t *testing.T) {
	t.Parallel()

	if Exchange != "tmd.services" || SchemaVersion != 1 || MaxSkew != 5*time.Minute {
		t.Errorf("Exchange %q, SchemaVersion %d, MaxSkew %s changed", Exchange, SchemaVersion, MaxSkew)
	}

	types := []string{TypeAnnounce, TypeDiscover, TypeTokenRequest, TypeTokenReply}
	if want := []string{"announce", "discover", "token_request", "token_reply"}; !reflect.DeepEqual(types, want) {
		t.Errorf("message types %q, want %q", types, want)
	}
}

// TestContract_OpenGolden reads messages as an older service writes them.
func TestContract_OpenGolden(t *testing.T) {
	t.Parallel()

	c := newTestCodec(t, testSecret, goldenTime.Add(time.Minute))

	for _, g := range goldenMessages() {
		t.Run(g.typ, func(t *testing.T) {
			t.Parallel()

			got := reflect.New(reflect.TypeOf(g.decoded).Elem()).Interface()

			nonce, err := c.open(g.envelope(), g.typ, got)
			if err != nil {
				t.Fatal(err)
			}

			if nonce != g.nonce || !reflect.DeepEqual(got, g.decoded) {
				t.Errorf("open = %q, %+v; want %q, %+v", nonce, got, g.nonce, g.decoded)
			}
		})
	}
}

// TestContract_EncodeBodies writes the bodies byte for byte as the golden
// messages carry them, so older services verify the same bytes.
func TestContract_EncodeBodies(t *testing.T) {
	t.Parallel()

	for _, g := range goldenMessages() {
		t.Run(g.typ, func(t *testing.T) {
			t.Parallel()

			got, err := json.Marshal(g.decoded)
			if err != nil {
				t.Fatal(err)
			}

			if string(got) != g.body {
				t.Errorf("body\n got %s\nwant %s", got, g.body)
			}
		})
	}
}

// TestContract_SealShape checks what seal writes against the scheme itself:
// the envelope's fields in order, and a MAC computed from the spec.
func TestContract_SealShape(t *testing.T) {
	t.Parallel()

	c := newTestCodec(t, testSecret, goldenTime)

	msg, nonce, err := c.seal(TypeDiscover, Discover{Client: testClient})
	if err != nil {
		t.Fatal(err)
	}

	if len(nonce) != 2*nonceBytes {
		t.Errorf("nonce %q is not %d hex bytes", nonce, nonceBytes)
	}

	want := fmt.Sprintf(`{"schema_version":1,"type":"discover","ts":"2026-12-07T12:00:00Z","nonce":%q,"body":{"client":"tiles"},"mac":%q}`,
		nonce, specMAC(testSecret, TypeDiscover, "2026-12-07T12:00:00Z", nonce, `{"client":"tiles"}`))
	if !bytes.Equal(msg, []byte(want)) {
		t.Errorf("seal\n got %s\nwant %s", msg, want)
	}
}

func TestContract_OpenGoldenToken(t *testing.T) {
	t.Parallel()

	c := newTestCodec(t, testSecret, goldenTime)

	got, err := c.openToken(goldenRequestNonce, goldenSealedToken)
	if err != nil || got != goldenToken {
		t.Errorf("openToken = %q, %v; want %q", got, err, goldenToken)
	}

	// The key is bound to the request nonce: another request can't open it.
	if _, err := c.openToken("b0b1b2b3b4b5b6b7b8b9babbbcbdbebf", goldenSealedToken); err == nil {
		t.Error("opened the token with another request's nonce")
	}
}

// specMAC is the MAC as the package doc specifies it, written apart from
// codec.mac: HMAC-SHA256 over the length-prefixed exchange, schema version,
// type, time, nonce and body, each followed by a newline.
func specMAC(secret []byte, typ, ts, nonce, body string) string {
	h := hmac.New(sha256.New, secret)
	for _, part := range []string{"tmd.services", "1", typ, ts, nonce, body} {
		h.Write(fmt.Appendf(nil, "%d:%s\n", len(part), part))
	}

	return hex.EncodeToString(h.Sum(nil))
}
