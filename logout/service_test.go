package logout_test

import (
	"context"
	"errors"
	"log/slog"
	"slices"
	"sync"
	"testing"
	"time"

	"nilswitt.dev/tmd-kit/internal/testutil"
	"nilswitt.dev/tmd-kit/logout"
)

type fakeLogoutVerifier struct {
	l   logout.Logout
	err error
}

func (f fakeLogoutVerifier) VerifyLogoutToken(context.Context, string) (logout.Logout, error) {
	return f.l, f.err
}

type fakeLogoutRepo struct {
	mu        sync.Mutex
	logouts   map[string]logout.Logout
	announced map[string]bool
	err       error
}

func newFakeLogoutRepo() *fakeLogoutRepo {
	return &fakeLogoutRepo{logouts: map[string]logout.Logout{}, announced: map[string]bool{}}
}

func (r *fakeLogoutRepo) Add(_ context.Context, l logout.Logout, announce bool) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.err != nil {
		return false, r.err
	}

	if _, ok := r.logouts[l.ID]; ok {
		return false, nil
	}

	r.logouts[l.ID] = l
	r.announced[l.ID] = !announce

	return true, nil
}

func (r *fakeLogoutRepo) Since(_ context.Context, t time.Time) ([]logout.Logout, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	var out []logout.Logout

	for _, l := range r.logouts {
		if l.IssuedAt.After(t) {
			out = append(out, l)
		}
	}

	return out, nil
}

func (r *fakeLogoutRepo) Unannounced(context.Context) ([]logout.Logout, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	var out []logout.Logout

	for id, done := range r.announced {
		if !done {
			out = append(out, r.logouts[id])
		}
	}

	return out, nil
}

func (r *fakeLogoutRepo) MarkAnnounced(_ context.Context, id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	r.announced[id] = true

	return nil
}

func (r *fakeLogoutRepo) DeleteBefore(_ context.Context, t time.Time) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	for id, l := range r.logouts {
		if l.IssuedAt.Before(t) {
			delete(r.logouts, id)
			delete(r.announced, id)
		}
	}

	return nil
}

func (r *fakeLogoutRepo) isAnnounced(id string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()

	return r.announced[id]
}

type fakeSessionEnder struct {
	mu    sync.Mutex
	ended []string
}

func (f *fakeSessionEnder) EndForLogout(_ context.Context, l logout.Logout, _ time.Time) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.ended = append(f.ended, l.ID)

	return 1, nil
}

type fakeBroadcaster struct {
	mu        sync.Mutex
	published []logout.Logout
	err       error
}

func (f *fakeBroadcaster) Publish(_ context.Context, l logout.Logout) error {
	f.mu.Lock()
	defer f.mu.Unlock()

	if f.err != nil {
		return f.err
	}

	f.published = append(f.published, l)

	return nil
}

func (f *fakeBroadcaster) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()

	return len(f.published)
}

func discardLogger() *slog.Logger { return slog.New(slog.DiscardHandler) }

func TestService_BackchannelLogout(t *testing.T) {
	t.Parallel()

	at := time.Now().Add(-time.Minute)
	l := logout.Logout{ID: "l1", Issuer: "https://idp/", Subject: userAlice, IssuedAt: at}
	repo, sessions, bus := newFakeLogoutRepo(), &fakeSessionEnder{}, &fakeBroadcaster{}
	s := logout.New(logout.Deps{
		Origin:   testOrigin,
		Verifier: fakeLogoutVerifier{l: l}, Store: repo, Sessions: sessions, Broadcast: bus, Log: discardLogger(),
	})

	if err := s.BackchannelLogout(t.Context(), "token"); err != nil {
		t.Fatal(err)
	}

	if got := repo.logouts["l1"]; got.Origin != testOrigin {
		t.Errorf("stored %+v, want origin %q", got, testOrigin)
	}

	if !slices.Equal(sessions.ended, []string{"l1"}) {
		t.Errorf("sessions ended for %v", sessions.ended)
	}

	if !s.Revoked(userAlice, "", at.Add(-time.Second)) {
		t.Error("an older token of alice is not revoked")
	}

	if s.Revoked(userAlice, "", at.Add(time.Second)) {
		t.Error("a newer token of alice is revoked")
	}

	if s.Revoked(userBob, "", at.Add(-time.Second)) {
		t.Error("bob's token is revoked")
	}

	if s.Revoked("", "", at.Add(-time.Second)) {
		t.Error("a token without subject and sid is revoked")
	}

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})

	go func() { s.Run(ctx); close(done) }()

	testutil.Eventually(t, 5*time.Second, "the logout to be announced", func() bool { return repo.isAnnounced("l1") })
	cancel()
	<-done

	if !repo.isAnnounced("l1") || bus.count() != 1 {
		t.Errorf("announced %t, published %d times", repo.isAnnounced("l1"), bus.count())
	}
}

func TestService_KeepsUnannouncedWhenBrokerDown(t *testing.T) {
	t.Parallel()

	l := logout.Logout{ID: "l1", Subject: userAlice, IssuedAt: time.Now()}
	repo, bus := newFakeLogoutRepo(), &fakeBroadcaster{err: logout.ErrBrokerUnavailable}

	s := logout.New(logout.Deps{
		Origin:   testOrigin,
		Verifier: fakeLogoutVerifier{l: l}, Store: repo, Sessions: &fakeSessionEnder{}, Broadcast: bus, Log: discardLogger(),
	})
	if err := s.BackchannelLogout(t.Context(), "token"); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()

	s.Run(ctx)

	if repo.isAnnounced("l1") {
		t.Error("marked announced although publishing failed")
	}
}

func TestService_RejectsInvalidToken(t *testing.T) {
	t.Parallel()

	repo := newFakeLogoutRepo()

	s := logout.New(logout.Deps{
		Origin:   testOrigin,
		Verifier: fakeLogoutVerifier{err: logout.ErrInvalid}, Store: repo, Sessions: &fakeSessionEnder{}, Log: discardLogger(),
	})
	if err := s.BackchannelLogout(t.Context(), "bad"); !errors.Is(err, logout.ErrInvalid) {
		t.Fatalf("err = %v, want logout.ErrInvalid", err)
	}

	if len(repo.logouts) != 0 {
		t.Error("stored a rejected logout")
	}
}

func TestService_Receive(t *testing.T) {
	t.Parallel()

	now := time.Now()

	tests := []struct {
		name    string
		l       logout.Logout
		wantErr error
		stored  bool
	}{
		{"from another service", logout.Logout{ID: "x", SID: "s1", IssuedAt: now, Origin: "tiles"}, nil, true},
		{"expired", logout.Logout{ID: "x", Subject: "a", IssuedAt: now.Add(-48 * time.Hour)}, nil, false},
		{"no id", logout.Logout{Subject: "a", IssuedAt: now}, logout.ErrInvalid, false},
		{"no target", logout.Logout{ID: "x", IssuedAt: now}, logout.ErrInvalid, false},
		{"no time", logout.Logout{ID: "x", Subject: "a"}, logout.ErrInvalid, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			repo := newFakeLogoutRepo()

			s := logout.New(logout.Deps{
				Origin: testOrigin,
				Store:  repo, Sessions: &fakeSessionEnder{}, Broadcast: &fakeBroadcaster{}, Log: discardLogger(),
			})
			if err := s.Receive(t.Context(), tt.l); !errors.Is(err, tt.wantErr) {
				t.Fatalf("err = %v, want %v", err, tt.wantErr)
			}

			if _, ok := repo.logouts["x"]; ok != tt.stored {
				t.Errorf("stored = %t, want %t", ok, tt.stored)
			}

			if tt.stored && repo.isAnnounced("x") != true {
				t.Error("a received logout is announced again")
			}
		})
	}
}

func TestService_LoadsOtherInstancesLogouts(t *testing.T) {
	t.Parallel()

	repo := newFakeLogoutRepo()

	at := time.Now().Add(-time.Minute)
	if _, err := repo.Add(t.Context(), logout.Logout{ID: "old", Subject: userBob, IssuedAt: at.Add(-48 * time.Hour)}, false); err != nil {
		t.Fatal(err)
	}

	if _, err := repo.Add(t.Context(), logout.Logout{ID: "new", Subject: userAlice, IssuedAt: at}, false); err != nil {
		t.Fatal(err)
	}

	s := logout.New(logout.Deps{Origin: testOrigin, Store: repo, Sessions: &fakeSessionEnder{}, Log: discardLogger()})
	if err := s.Load(t.Context()); err != nil {
		t.Fatal(err)
	}

	if !s.Revoked(userAlice, "", at.Add(-time.Second)) {
		t.Error("a logout stored by another instance is not loaded")
	}

	if s.Revoked(userBob, "", at.Add(-72*time.Hour)) {
		t.Error("an expired logout is loaded")
	}
}

func TestService_WithoutSessions(t *testing.T) {
	t.Parallel()

	at := time.Now().Add(-time.Minute)
	repo := newFakeLogoutRepo()
	s := logout.New(logout.Deps{
		Origin: "address", Verifier: fakeLogoutVerifier{l: logout.Logout{ID: "l1", SID: "s1", IssuedAt: at}}, Store: repo,
	})

	if err := s.BackchannelLogout(t.Context(), "token"); err != nil {
		t.Fatal(err)
	}

	if got := repo.logouts["l1"].Origin; got != "address" {
		t.Errorf("origin = %q, want address", got)
	}

	if !s.Revoked(userAlice, "s1", at.Add(-time.Second)) {
		t.Error("a token of the logged-out session is not revoked")
	}

	if s.Revoked(userAlice, "s2", at.Add(-time.Second)) {
		t.Error("a token of another session is revoked")
	}
}

func TestCheckRetention(t *testing.T) {
	t.Parallel()

	const day = 24 * time.Hour

	tests := []struct {
		name      string
		retention time.Duration
		lifetimes []time.Duration
		wantErr   bool
	}{
		{name: "the defaults", retention: logout.DefaultRetention, lifetimes: []time.Duration{day, day}},
		{name: "as long as a token", retention: day, lifetimes: []time.Duration{day}, wantErr: true},
		{name: "shorter than the pass", retention: 2 * day, lifetimes: []time.Duration{time.Hour, 3 * day}, wantErr: true},
		{name: "nothing to revoke", retention: time.Minute},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			if err := logout.CheckRetention(tt.retention, tt.lifetimes...); (err != nil) != tt.wantErr {
				t.Errorf("err = %v, want one: %t", err, tt.wantErr)
			}
		})
	}
}
