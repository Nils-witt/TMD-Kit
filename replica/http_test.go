package replica

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// TestClient_GivesUpOnASilentInstance has an instance that takes the request
// and never answers, as one does after the connection was lost.
func TestClient_GivesUpOnASilentInstance(t *testing.T) {
	t.Parallel()

	done := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-done }))

	t.Cleanup(func() {
		close(done)
		srv.Close()
	})

	c, err := NewClient(ClientOptions{
		BaseURL: srv.URL, RemoteID: "a", ID: "b", Key: testKey(t), AllowHTTP: true, HTTP: newHTTPClient(newTransport(50 * time.Millisecond)),
	})
	if err != nil {
		t.Fatal(err)
	}

	start := time.Now()

	if _, err := c.Batches(t.Context(), "e", 0, time.Second); err == nil || time.Since(start) > 10*time.Second {
		t.Errorf("Batches() = %v after %s", err, time.Since(start))
	}
}
