package replica

import (
	"context"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const (
	ownID   = "own"
	elw     = "ELW 1"
	elwName = `"name":"ELW 1"`
)

func noInstance(context.Context, string) (*rsa.PublicKey, error) {
	return nil, nil //nolint:nilnil // an unknown instance
}

func directoryClient(t *testing.T, id string) *Client {
	t.Helper()

	key := testKey(t)
	opts := HandlerOptions{
		ID:        ownID,
		PublicKey: noInstance,
		Directory: &Directory{Key: key, Instances: func(context.Context) ([]Instance, error) {
			return []Instance{{Name: elw, UnitsURL: "https://units.elw1.example"}}, nil
		}},
	}

	h, err := NewHandler(nil, opts)
	if err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)

	c, err := NewClient(ClientOptions{BaseURL: srv.URL, RemoteID: ownID, ID: id, Key: key, AllowHTTP: true})
	if err != nil {
		t.Fatal(err)
	}

	return c
}

func TestDirectory_OnlyForTheOwnStack(t *testing.T) {
	t.Parallel()

	own := directoryClient(t, ownID)

	list, err := own.Instances(t.Context())
	if err != nil || len(list) != 1 || list[0].Name != elw {
		t.Errorf("Instances = %+v, %v", list, err)
	}

	// Even with the right key, as a registered cache would have its own.
	other := directoryClient(t, "cache")
	if _, err := other.Instances(t.Context()); err == nil || !strings.Contains(err.Error(), "401") {
		t.Errorf("another instance: %v, want a 401", err)
	}
}

func TestDirectory_RefusesForgedAndOldAnswers(t *testing.T) {
	t.Parallel()

	key, now := testKey(t), time.Now()

	good, err := sealDirectory(key, directory{Version: directoryVersion, At: now, Instances: []Instance{{Name: elw}}})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := openDirectory(&key.PublicKey, good, now); err != nil {
		t.Errorf("a good answer: %v", err)
	}

	changed := Envelope{Payload: []byte(strings.Replace(string(good.Payload), elwName, `"name":"ELW 2"`, 1)), Signature: good.Signature}

	for name, open := range map[string]func() error{
		"changed":     func() error { _, err := openDirectory(&key.PublicKey, changed, now); return err },
		"another key": func() error { _, err := openDirectory(&testKey(t).PublicKey, good, now); return err },
		"old":         func() error { _, err := openDirectory(&key.PublicKey, good, now.Add(time.Hour)); return err },
		"as a batch":  func() error { _, err := good.open(&key.PublicKey, kindBatch, "api"); return err },
	} {
		if err := open(); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v, want ErrInvalid", name, err)
		}
	}
}

// The API and the services of a stack are updated one after the other.
func TestContract_Directory(t *testing.T) {
	t.Parallel()

	got, err := json.Marshal(directory{
		Version: 1, At: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
		Instances: []Instance{{Name: "n", ServerID: "s", PublicKey: "k", APIURL: "a", AddressURL: "b", TilesURL: "c", UnitsURL: "d"}},
	})
	if err != nil {
		t.Fatal(err)
	}

	const want = `{"v":1,"at":"2026-01-02T03:04:05Z","instances":[{"name":"n","server_id":"s","public_key":"k",` +
		`"api_url":"a","address_url":"b","tiles_url":"c","units_url":"d"}]}`
	if string(got) != want {
		t.Errorf("directory = %s, want %s", got, want)
	}
}
