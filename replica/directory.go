package replica

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"
)

const (
	directoryVersion = 1
	// directoryContext keeps the signature of a directory apart from those
	// of the log.
	directoryContext = "tmd-instances-v1\x00"
	// directoryMaxAge is how old an answer may be, so an old one with an
	// instance that was disabled since cannot be replayed for long.
	directoryMaxAge = 5 * time.Minute
)

// Instance is another instance of the stack that may get the data: an
// enabled cache of the list the admins keep in the API.
type Instance struct {
	Name     string `json:"name"`
	ServerID string `json:"server_id"`
	// PublicKey is PEM-encoded (ParsePublicKey).
	PublicKey string `json:"public_key"`
	// The origins of its services, empty for one it does not have.
	APIURL     string `json:"api_url"`
	AddressURL string `json:"address_url"`
	TilesURL   string `json:"tiles_url"`
	UnitsURL   string `json:"units_url"`
}

type directory struct {
	Version   int        `json:"v"`
	At        time.Time  `json:"at"`
	Instances []Instance `json:"instances"`
}

// Directory lets the API tell the other services of its own stack, which
// share its identity, about the instances (HandlerOptions.Directory).
type Directory struct {
	// Key is the private key of this instance.
	Key *rsa.PrivateKey
	// Instances returns the enabled caches.
	Instances func(ctx context.Context) ([]Instance, error)
}

var errNotOwn = errors.New("replica: the directory is for the own stack only")

// directory answers GET /instances to whoever signs as this instance.
func (h *handler) directory(w http.ResponseWriter, r *http.Request) {
	own := &h.opts.Directory.Key.PublicKey

	_, err := h.verify(r, func(_ context.Context, id string) (*rsa.PublicKey, error) {
		if id != h.opts.ID {
			return nil, errNotOwn
		}

		return own, nil
	})
	if err != nil {
		h.reject(w, r, err)
		return
	}

	list, err := h.opts.Directory.Instances(r.Context())
	if err == nil {
		var e Envelope
		if e, err = sealDirectory(h.opts.Directory.Key, directory{Version: directoryVersion, At: time.Now().UTC(), Instances: list}); err == nil {
			writeJSON(w, r, e)
			return
		}
	}

	h.opts.Log.ErrorContext(r.Context(), "answering with the instances", "error", err)
	http.Error(w, "internal server error", http.StatusInternalServerError)
}

// Instances returns the enabled caches from the API of the own stack: the
// client's RemoteID must be its ID. The answer is signed, so it may come
// over plain HTTP inside the stack's network.
func (c *Client) Instances(ctx context.Context) ([]Instance, error) {
	var e Envelope
	if err := c.get(ctx, "instances", nil, &e); err != nil {
		return nil, err
	}

	return openDirectory(&c.opts.Key.PublicKey, e, time.Now())
}

func directoryDigest(b []byte) []byte {
	return payloadHash(append([]byte(directoryContext), b...))
}

func sealDirectory(key *rsa.PrivateKey, d directory) (Envelope, error) {
	b, err := json.Marshal(d)
	if err != nil {
		return Envelope{}, fmt.Errorf("replica: encoding the instances: %w", err)
	}

	sig, err := rsa.SignPSS(rand.Reader, key, crypto.SHA256, directoryDigest(b), nil)
	if err != nil {
		return Envelope{}, fmt.Errorf("replica: signing the instances: %w", err)
	}

	return Envelope{Payload: b, Signature: sig}, nil
}

func openDirectory(key *rsa.PublicKey, e Envelope, now time.Time) ([]Instance, error) {
	if err := rsa.VerifyPSS(key, crypto.SHA256, directoryDigest(e.Payload), e.Signature, nil); err != nil {
		return nil, fmt.Errorf("%w: signature of the instances: %w", ErrInvalid, err)
	}

	var d directory
	if err := json.Unmarshal(e.Payload, &d); err != nil {
		return nil, fmt.Errorf("%w: decoding the instances: %w", ErrInvalid, err)
	}

	if d.Version != directoryVersion {
		return nil, fmt.Errorf("%w: version %d of the instances", ErrInvalid, d.Version)
	}

	if age := now.Sub(d.At); age > directoryMaxAge || age < -directoryMaxAge {
		return nil, fmt.Errorf("%w: the instances are from %s", ErrInvalid, d.At)
	}

	return d.Instances, nil
}
