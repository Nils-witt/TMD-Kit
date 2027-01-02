package oidcauth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"
)

const (
	// keyFetchInterval is how long an answer of the provider is used again.
	// go-oidc asks for the key set with every token whose signature does not
	// match, so anyone can make it ask. A new signing key is thus accepted
	// this much later at worst.
	keyFetchInterval = 30 * time.Second
	// fetchRetryInterval is how long a failure is, short so a provider that
	// restarts is found again soon.
	fetchRetryInterval = 5 * time.Second
	// fetchTimeout bounds a request, which every sign-in may be waiting for.
	fetchTimeout = 10 * time.Second
	// maxDocument bounds a discovery document or key set.
	maxDocument = 1 << 20
)

// fetchLimiter is the transport of the verifier's requests, which only read
// discovery documents and key sets. It bounds how often and how long the
// provider is asked.
type fetchLimiter struct {
	next http.RoundTripper
	now  func() time.Time

	mu sync.Mutex
	// answers are by URL: those of the configured issuers only.
	answers map[string]*fetchAnswer
}

// fetchAnswer is the last answer for a URL. Its mutex is held while asking,
// so a slow issuer holds up only its own tokens.
type fetchAnswer struct {
	mu   sync.Mutex
	at   time.Time
	body []byte
	err  error
}

func newFetchLimiter(next http.RoundTripper, now func() time.Time) *fetchLimiter {
	return &fetchLimiter{next: next, now: now, answers: map[string]*fetchAnswer{}}
}

// RoundTrip implements http.RoundTripper.
func (f *fetchLimiter) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Method != http.MethodGet {
		return nil, fmt.Errorf("oidcauth: unexpected %s request", req.Method)
	}

	a := f.answer(req.URL.String())

	a.mu.Lock()
	defer a.mu.Unlock()

	keep := keyFetchInterval
	if a.err != nil {
		keep = fetchRetryInterval
	}

	if a.at.IsZero() || f.now().Sub(a.at) >= keep {
		ctx, cancel := context.WithTimeout(req.Context(), fetchTimeout)
		defer cancel()

		body, err := fetchDocument(f.next, req.Clone(ctx))
		if err != nil && errors.Is(req.Context().Err(), context.Canceled) {
			// The caller gave up, which says nothing about the provider.
			return nil, err
		}

		a.at, a.body, a.err = f.now(), body, err
	}

	if a.err != nil {
		return nil, a.err
	}

	return jsonResponse(req, a.body), nil
}

func (f *fetchLimiter) answer(url string) *fetchAnswer {
	f.mu.Lock()
	defer f.mu.Unlock()

	a, ok := f.answers[url]
	if !ok {
		a = &fetchAnswer{}
		f.answers[url] = a
	}

	return a
}

// fetchDocument returns the JSON document req answers through next.
func fetchDocument(next http.RoundTripper, req *http.Request) ([]byte, error) {
	res, err := next.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = res.Body.Close() }()

	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("oidcauth: %s answered %s", req.URL.Redacted(), res.Status)
	}

	body, err := io.ReadAll(io.LimitReader(res.Body, maxDocument+1))
	if err != nil {
		return nil, fmt.Errorf("oidcauth: reading %s: %w", req.URL.Redacted(), err)
	}

	// Also keeps the page of a captive portal out of the disk cache.
	if len(body) > maxDocument || !json.Valid(body) {
		return nil, errors.New("oidcauth: " + req.URL.Redacted() + " did not answer a JSON document")
	}

	return body, nil
}

func jsonResponse(req *http.Request, body []byte) *http.Response {
	return &http.Response{
		Status: "200 OK", StatusCode: http.StatusOK, Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1,
		Header:        http.Header{"Content-Type": {"application/json"}},
		Body:          io.NopCloser(bytes.NewReader(body)),
		ContentLength: int64(len(body)),
		Request:       req,
	}
}
