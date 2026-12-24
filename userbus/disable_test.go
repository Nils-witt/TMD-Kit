package userbus_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"nilswitt.dev/tmd-kit/userbus"
)

type fakeDisabler struct {
	disabled map[string]time.Time
	err      error
}

func (f fakeDisabler) DisableUser(_ context.Context, subject string, at time.Time) error {
	f.disabled[subject] = at
	return f.err
}

func TestDisableUsers(t *testing.T) {
	t.Parallel()

	at := time.Unix(1_800_000_000, 0)
	down := errors.New("database down")

	for _, tt := range []struct {
		name, event  string
		err          error
		wantDisabled bool
		wantNext     bool
	}{
		{name: "disabled", event: userbus.TypeUserDisabled, wantDisabled: true, wantNext: true},
		{name: "another event", event: "user.renamed", wantNext: true},
		{name: "delivered again after a failure", event: userbus.TypeUserDisabled, err: down, wantDisabled: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			isNextCalled := false
			d := fakeDisabler{disabled: map[string]time.Time{}, err: tt.err}
			h := userbus.DisableUsers(d, func(context.Context, userbus.Event) error {
				isNextCalled = true
				return nil
			})

			if err := h(t.Context(), userbus.Event{Type: tt.event, Sub: "s", At: at}); !errors.Is(err, tt.err) {
				t.Errorf("err = %v, want %v", err, tt.err)
			}

			if got, ok := d.disabled["s"]; ok != tt.wantDisabled || (ok && !got.Equal(at)) {
				t.Errorf("disabled = %v, %v", got, ok)
			}

			if isNextCalled != tt.wantNext {
				t.Errorf("next called = %v, want %v", isNextCalled, tt.wantNext)
			}
		})
	}
}
