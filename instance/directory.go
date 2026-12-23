package instance

import (
	"context"
	"crypto/rsa"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"nilswitt.dev/tmd-kit/replica"
)

const (
	// directoryFresh is how long the list is used without asking again.
	directoryFresh = 30 * time.Second
	// directoryStale is how long it is used while the API does not answer:
	// long enough for a restart, short enough that a cache that was cut off
	// does not keep its access.
	directoryStale = 10 * time.Minute
	// directoryTimeout bounds asking the API.
	directoryTimeout = 5 * time.Second
)

// lister is a *replica.Client of the API of the own stack.
type lister interface {
	Instances(ctx context.Context) ([]replica.Instance, error)
}

// directory keeps the API's list of caches.
type directory struct {
	api lister
	log *slog.Logger
	now func() time.Time

	mu    sync.Mutex
	list  []replica.Instance
	at    time.Time
	tried time.Time
}

// instances returns the enabled caches. Requests wait for each other, so a
// burst asks the API once; a failure is not repeated for directoryTimeout.
func (d *directory) instances(ctx context.Context) ([]replica.Instance, error) {
	d.mu.Lock()
	defer d.mu.Unlock()

	now := d.now()
	if !d.at.IsZero() && now.Sub(d.at) < directoryFresh {
		return d.list, nil
	}

	var err error

	if d.tried.IsZero() || now.Sub(d.tried) >= directoryTimeout {
		// Not the caller's: a client that leaves must not fail the others.
		askCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), directoryTimeout)
		defer cancel()

		var list []replica.Instance

		if list, err = d.api.Instances(askCtx); err == nil {
			d.list, d.at, d.tried = list, d.now(), time.Time{}
			return list, nil
		}

		d.tried = d.now()
		d.log.WarnContext(ctx, "asking the api for the caches failed", "error", err)
	}

	if !d.at.IsZero() && now.Sub(d.at) < directoryStale {
		return d.list, nil
	}

	return nil, fmt.Errorf("instance: the api's list of caches is not available: %w", errOr(err))
}

func errOr(err error) error {
	if err != nil {
		return err
	}

	return errRecentlyFailed
}

// publicKey fits replica.HandlerOptions.PublicKey.
func (d *directory) publicKey(ctx context.Context, id string) (*rsa.PublicKey, error) {
	list, err := d.instances(ctx)
	if err != nil {
		return nil, err
	}

	for _, in := range list {
		if in.ServerID == id && in.PublicKey != "" {
			return replica.ParsePublicKey(in.PublicKey)
		}
	}

	return nil, nil //nolint:nilnil // how PublicKey says that the instance is unknown
}
