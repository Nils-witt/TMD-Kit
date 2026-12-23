package replica

import (
	"compress/gzip"
	"context"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

const (
	tokenTTL      = 5 * time.Minute
	tokenSkew     = time.Minute
	tokenIssuer   = "tmd-replica"
	bearerPrefix  = "Bearer "
	maxWait       = 30 * time.Second
	waitInterval  = time.Second
	clientTimeout = 5 * time.Minute
	// headerTimeout is how long an instance may take to begin its answer.
	// A vehicle that loses its connection is not told, so without a limit it
	// would wait clientTimeout before asking its peers.
	headerTimeout = maxWait + 15*time.Second
	dialTimeout   = 10 * time.Second
	// pingAfter and pingTimeout find out that an HTTP/2 connection is dead,
	// which would otherwise be used again after a timeout.
	pingAfter   = 15 * time.Second
	pingTimeout = 10 * time.Second
	// maxAnswerBytes bounds an answer: maxResponseBytes and one row as large
	// as PostgreSQL's jsonb may get in practice, as base64.
	maxAnswerBytes = 128 << 20
	maxErrorBytes  = 4 << 10
)

type envelopes struct {
	Envelopes []Envelope `json:"envelopes"`
}

// HandlerOptions configures NewHandler.
type HandlerOptions struct {
	// ID is the server UUID of this instance (serverid): requests must be
	// signed for it.
	ID string
	// PublicKey returns the public key of the instance id, and nil when it
	// is unknown or disabled. Every row of the replicated tables is open to
	// whoever has a key here.
	PublicKey func(ctx context.Context, id string) (*rsa.PublicKey, error)
	// OnRequest is told how far a cache is when it asks for batches, e.g. to
	// monitor the lag. May be nil.
	OnRequest func(ctx context.Context, id, epoch string, position int64)
	// Files opens the file with a SHA-256 digest (lowercase hex) that the
	// replicated rows refer to; an error wrapping fs.ErrNotExist means there
	// is none. Nil serves no files.
	Files func(ctx context.Context, digest string) (io.ReadSeekCloser, error)
	// Directory also serves GET /instances to the services of the own
	// stack: only the API has the list. Nil serves none.
	Directory *Directory
	Log       *slog.Logger
}

type handler struct {
	store *Store
	opts  HandlerOptions
}

// NewHandler serves the log to other instances: GET /status, /batches,
// /snapshot and, with HandlerOptions.Files, /files/{digest}, to be mounted
// below a prefix with http.StripPrefix. It serves caches and peers alike, and checks the requests itself (see NewClient), so
// it goes outside the service's own authentication. /batches waits up to 30 s:
// a request timeout of the service must not apply.
func NewHandler(store *Store, opts HandlerOptions) (http.Handler, error) {
	if opts.ID == "" || opts.PublicKey == nil {
		return nil, errors.New("replica: a handler needs an id and public keys")
	}

	if d := opts.Directory; d != nil && (d.Key == nil || d.Instances == nil) {
		return nil, errors.New("replica: a directory needs a key and instances")
	}

	if opts.Log == nil {
		opts.Log = slog.Default()
	}

	h := &handler{store: store, opts: opts}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /status", h.authenticated(h.status))
	mux.HandleFunc("GET /batches", h.authenticated(h.batches))
	mux.HandleFunc("GET /snapshot", h.authenticated(h.snapshot))

	if opts.Files != nil {
		mux.HandleFunc("GET /files/{digest}", h.files)
	}

	if opts.Directory != nil {
		mux.HandleFunc("GET /instances", h.directory)
	}

	return mux, nil
}

// authenticated runs next with the ID of the instance that signed the
// request, and answers what it returns.
func (h *handler) authenticated(next func(r *http.Request, id string) (any, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, err := h.authenticate(r)
		if err != nil {
			h.reject(w, r, err)
			return
		}

		body, err := next(r, id)

		switch {
		case err == nil:
			writeJSON(w, r, body)
		case errors.Is(err, errBadRequest):
			http.Error(w, "bad request", http.StatusBadRequest)
		case errors.Is(err, ErrGone):
			http.Error(w, "gone", http.StatusGone)
		case r.Context().Err() != nil:
			// The client left.
		default:
			h.opts.Log.ErrorContext(r.Context(), "answering a replica request", "instance", id, "error", err)
			http.Error(w, "internal server error", http.StatusInternalServerError)
		}
	}
}

func (h *handler) reject(w http.ResponseWriter, r *http.Request, err error) {
	h.opts.Log.WarnContext(r.Context(), "replica request rejected", "error", err)
	http.Error(w, "unauthorized", http.StatusUnauthorized)
}

var errBadRequest = errors.New("replica: bad request")

// authenticate returns the registered instance that signed the request.
func (h *handler) authenticate(r *http.Request) (string, error) {
	return h.verify(r, h.opts.PublicKey)
}

// verify checks the request's token with the key publicKey has for its kid.
func (h *handler) verify(r *http.Request, publicKey func(context.Context, string) (*rsa.PublicKey, error)) (string, error) {
	raw, ok := strings.CutPrefix(r.Header.Get("Authorization"), bearerPrefix)
	if !ok {
		return "", errors.New("no bearer token")
	}

	tok, err := jwt.ParseSigned(raw, []jose.SignatureAlgorithm{jose.RS256})
	if err != nil {
		return "", fmt.Errorf("parsing the token: %w", err)
	}

	if len(tok.Headers) != 1 || tok.Headers[0].KeyID == "" {
		return "", errors.New("the token names no key")
	}

	id := tok.Headers[0].KeyID

	key, err := publicKey(r.Context(), id)
	if err != nil {
		return "", fmt.Errorf("looking up instance %q: %w", id, err)
	}

	if key == nil {
		return "", fmt.Errorf("unknown instance %q", id)
	}

	var c jwt.Claims
	if err := tok.Claims(key, &c); err != nil {
		return "", fmt.Errorf("token of instance %q: %w", id, err)
	}

	// Validate skips claims that are missing.
	if c.Expiry == nil || c.IssuedAt == nil || c.Expiry.Time().Sub(c.IssuedAt.Time()) > tokenTTL {
		return "", fmt.Errorf("token of instance %q is valid for too long", id)
	}

	expected := jwt.Expected{Issuer: tokenIssuer, Subject: id, AnyAudience: jwt.Audience{h.opts.ID}, Time: time.Now()}
	if err := c.ValidateWithLeeway(expected, tokenSkew); err != nil {
		return "", fmt.Errorf("token of instance %q: %w", id, err)
	}

	return id, nil
}

func (h *handler) status(r *http.Request, _ string) (any, error) {
	return h.store.Status(r.Context())
}

func (h *handler) batches(r *http.Request, id string) (any, error) {
	q := r.URL.Query()

	after, afterErr := strconv.ParseInt(q.Get("after"), 10, 64)
	wait, waitErr := time.ParseDuration(q.Get("wait"))

	if afterErr != nil || waitErr != nil || after < 0 {
		return nil, errBadRequest
	}

	epoch := q.Get("epoch")
	if h.opts.OnRequest != nil {
		h.opts.OnRequest(r.Context(), id, epoch, after)
	}

	deadline := time.Now().Add(min(wait, maxWait))

	for {
		out, err := h.store.batches(r.Context(), epoch, after)
		if err != nil || len(out) > 0 || !time.Now().Add(waitInterval).Before(deadline) {
			return envelopes{Envelopes: out}, err
		}

		select {
		case <-r.Context().Done():
			return nil, r.Context().Err()
		case <-time.After(waitInterval):
		}
	}
}

func (h *handler) snapshot(r *http.Request, _ string) (any, error) {
	q := r.URL.Query()

	after, err := strconv.ParseInt(q.Get("after"), 10, 64)
	if err != nil || after < 0 {
		return nil, errBadRequest
	}

	out, err := h.store.snapshotChunks(r.Context(), q.Get("id"), after)

	return envelopes{Envelopes: out}, err
}

func writeJSON(w http.ResponseWriter, r *http.Request, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")

	var out io.Writer = w

	if strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
		w.Header().Set("Content-Encoding", "gzip")

		gz := gzip.NewWriter(w)
		defer func() { _ = gz.Close() }()

		out = gz
	}

	// An error here is the client's connection, which sees it too.
	_ = json.NewEncoder(out).Encode(body)
}

// ClientOptions configures a Client.
type ClientOptions struct {
	// BaseURL is where the other instance mounted its handler.
	BaseURL string
	// RemoteID is its server UUID.
	RemoteID string
	// ID and Key are this instance's server UUID and key pair.
	ID  string
	Key *rsa.PrivateKey
	// AllowHTTP accepts a plain http BaseURL, for development: the log would
	// cross the network readable.
	AllowHTTP bool
	// HTTP defaults to a client of its own.
	HTTP *http.Client
}

// Client is a Remote reached over HTTP.
type Client struct {
	opts   ClientOptions
	base   *url.URL
	signer jose.Signer
}

var _ Remote = (*Client)(nil)

// NewClient returns a Client.
func NewClient(opts ClientOptions) (*Client, error) {
	base, err := url.Parse(opts.BaseURL)
	if err != nil {
		return nil, fmt.Errorf("replica: base url: %w", err)
	}

	if base.Host == "" || base.Scheme != "https" && (base.Scheme != "http" || !opts.AllowHTTP) {
		return nil, fmt.Errorf("replica: the base url %s is not https", base.Redacted())
	}

	if opts.ID == "" || opts.RemoteID == "" || opts.Key == nil {
		return nil, errors.New("replica: a client needs both ids and a key")
	}

	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: opts.Key},
		(&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", opts.ID))
	if err != nil {
		return nil, fmt.Errorf("replica: creating the signer: %w", err)
	}

	if opts.HTTP == nil {
		opts.HTTP = newHTTPClient(sharedTransport)
	}

	return &Client{opts: opts, base: base, signer: signer}, nil
}

// sharedTransport keeps the connections of all clients: a service creates new
// ones whenever the list of instances is read.
var sharedTransport = newTransport(headerTimeout)

func newTransport(headerTimeout time.Duration) *http.Transport {
	return &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           (&net.Dialer{Timeout: dialTimeout}).DialContext,
		ForceAttemptHTTP2:     true,
		HTTP2:                 &http.HTTP2Config{SendPingTimeout: pingAfter, PingTimeout: pingTimeout},
		TLSHandshakeTimeout:   dialTimeout,
		ResponseHeaderTimeout: headerTimeout,
		IdleConnTimeout:       90 * time.Second,
		MaxIdleConns:          100,
	}
}

func newHTTPClient(transport *http.Transport) *http.Client {
	return &http.Client{
		Transport: transport,
		Timeout:   clientTimeout,
		// The token is for this instance only.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// Status implements Remote.
func (c *Client) Status(ctx context.Context) (Status, error) {
	var st Status

	err := c.get(ctx, "status", nil, &st)

	return st, err
}

// Batches implements Remote.
func (c *Client) Batches(ctx context.Context, epoch string, after int64, wait time.Duration) ([]Envelope, error) {
	var out envelopes

	err := c.get(ctx, "batches", url.Values{
		"epoch": {epoch}, "after": {strconv.FormatInt(after, 10)}, "wait": {wait.String()},
	}, &out)

	return out.Envelopes, err
}

// SnapshotChunks implements Remote.
func (c *Client) SnapshotChunks(ctx context.Context, id string, after int64) ([]Envelope, error) {
	var out envelopes

	err := c.get(ctx, "snapshot", url.Values{"id": {id}, "after": {strconv.FormatInt(after, 10)}}, &out)

	return out.Envelopes, err
}

func (c *Client) get(ctx context.Context, path string, query url.Values, out any) error {
	res, err := c.do(ctx, path, query, http.Header{})
	if err != nil {
		return err
	}
	defer func() { _ = res.Body.Close() }()

	if err := checkStatus(res, path, http.StatusOK); err != nil {
		return err
	}

	if err := json.NewDecoder(io.LimitReader(res.Body, maxAnswerBytes)).Decode(out); err != nil {
		return fmt.Errorf("replica: decoding the answer of %s: %w", path, err)
	}

	return nil
}

// do sends a signed GET request. The caller closes the answer's body.
func (c *Client) do(ctx context.Context, path string, query url.Values, header http.Header) (*http.Response, error) {
	token, err := c.token()
	if err != nil {
		return nil, err
	}

	u := c.base.JoinPath(path) //nolint:gosec // G125: path is a constant, or one with a checked digest
	u.RawQuery = query.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), http.NoBody)
	if err != nil {
		return nil, fmt.Errorf("replica: %s: %w", path, err)
	}

	req.Header = header
	req.Header.Set("Authorization", bearerPrefix+token)

	res, err := c.opts.HTTP.Do(req)
	if err != nil {
		return nil, fmt.Errorf("replica: %s: %w", path, err)
	}

	return res, nil
}

func checkStatus(res *http.Response, path string, want int) error {
	switch res.StatusCode {
	case want:
		return nil
	case http.StatusGone:
		return ErrGone
	default:
		msg, _ := io.ReadAll(io.LimitReader(res.Body, maxErrorBytes))
		return fmt.Errorf("replica: %s answered %s: %q", path, res.Status, strings.TrimSpace(string(msg)))
	}
}

func (c *Client) token() (string, error) {
	now := time.Now()

	raw, err := jwt.Signed(c.signer).Claims(jwt.Claims{
		Issuer: tokenIssuer, Subject: c.opts.ID, Audience: jwt.Audience{c.opts.RemoteID},
		IssuedAt: jwt.NewNumericDate(now), Expiry: jwt.NewNumericDate(now.Add(tokenTTL)),
	}).Serialize()
	if err != nil {
		return "", fmt.Errorf("replica: signing a token: %w", err)
	}

	return raw, nil
}
