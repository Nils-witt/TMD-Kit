package oidcauth

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"

	gooidc "github.com/coreos/go-oidc/v3/oidc"
)

const (
	// maxCachedDocument bounds a discovery document or key set.
	maxCachedDocument = 1 << 20
	// cachedFetchTimeout bounds a request that a stored copy can answer, so
	// a link that swallows packets does not hold up the start or a login.
	cachedFetchTimeout = 5 * time.Second
)

// diskCache is the transport of the verifier's requests, which only read
// discovery documents and key sets. It stores each answer in dir and gives
// the stored one when the provider cannot be reached.
type diskCache struct {
	dir  string
	next http.RoundTripper
}

// newDiskCacheClient returns a client fetching through a diskCache in dir.
func newDiskCacheClient(dir string) (*http.Client, error) {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, fmt.Errorf("oidcauth: creating the cache directory: %w", err)
	}

	return &http.Client{Transport: &diskCache{dir: dir, next: http.DefaultTransport}}, nil
}

// RoundTrip implements http.RoundTripper.
func (d *diskCache) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Method != http.MethodGet {
		return d.next.RoundTrip(req)
	}

	path := d.path(req.URL.String())

	stored, err := os.ReadFile(path) //nolint:gosec // G304: a hash below the operator's directory
	if err != nil {
		stored = nil
	}

	body, fetchErr := d.fetch(req, stored != nil)
	if fetchErr == nil {
		if !bytes.Equal(body, stored) {
			// Without a stored copy only a later offline start fails, so
			// this request still succeeds.
			_ = writeAtomic(path, body)
		}

		return jsonResponse(req, body), nil
	}

	if stored != nil {
		return jsonResponse(req, stored), nil
	}

	return nil, fetchErr
}

// path is where the answer of url is stored.
func (d *diskCache) path(url string) string {
	sum := sha256.Sum256([]byte(url))
	return filepath.Join(d.dir, hex.EncodeToString(sum[:])+".json")
}

func (d *diskCache) fetch(req *http.Request, hasStored bool) ([]byte, error) {
	if hasStored {
		ctx, cancel := context.WithTimeout(req.Context(), cachedFetchTimeout)
		defer cancel()

		req = req.Clone(ctx)
	}

	res, err := d.next.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = res.Body.Close() }()

	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("oidcauth: %s answered %s", req.URL.Redacted(), res.Status)
	}

	body, err := io.ReadAll(io.LimitReader(res.Body, maxCachedDocument+1))
	if err != nil {
		return nil, fmt.Errorf("oidcauth: reading %s: %w", req.URL.Redacted(), err)
	}

	// Also keeps the page of a captive portal out of the cache.
	if len(body) > maxCachedDocument || !json.Valid(body) {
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

func writeAtomic(path string, body []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) //nolint:errcheck // gone after the rename

	if _, err := tmp.Write(body); err != nil {
		_ = tmp.Close()
		return err
	}

	if err := tmp.Close(); err != nil {
		return err
	}

	return os.Rename(tmp.Name(), path)
}

// warmKeySet stores the key set of p, which go-oidc fetches only with the
// first token: a service restarted offline before that would have none.
func warmKeySet(ctx context.Context, client *http.Client, p *gooidc.Provider) error {
	var doc struct {
		JWKSURI string `json:"jwks_uri"`
	}
	if err := p.Claims(&doc); err != nil {
		return fmt.Errorf("oidcauth: decoding the discovery document: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, doc.JWKSURI, http.NoBody)
	if err != nil {
		return fmt.Errorf("oidcauth: key set url: %w", err)
	}

	res, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("oidcauth: fetching the key set: %w", err)
	}

	return res.Body.Close()
}
