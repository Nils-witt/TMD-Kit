package replica

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"time"
)

// files answers GET /files/{digest}, with ranges, so a download resumes.
func (h *handler) files(w http.ResponseWriter, r *http.Request) {
	id, err := h.authenticate(r)
	if err != nil {
		h.reject(w, r, err)
		return
	}

	digest := r.PathValue("digest")
	if !isDigest(digest) {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}

	f, err := h.opts.Files(r.Context(), digest)
	if errors.Is(err, fs.ErrNotExist) {
		http.Error(w, "gone", http.StatusGone)
		return
	}

	if err != nil {
		h.opts.Log.ErrorContext(r.Context(), "opening a file for an instance", "instance", id, "digest", digest, "error", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)

		return
	}

	defer func() { _ = f.Close() }()

	// Set, so that ServeContent does not guess it from the content.
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Cache-Control", "no-store")
	http.ServeContent(w, r, "", time.Time{}, f)
}

func isDigest(s string) bool {
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == sha256.Size && hex.EncodeToString(b) == s
}

// Download gets the file with the SHA-256 digest into dst, continuing after
// what dst already holds, and checks it as a whole: the remote need not be
// trusted. After an error call it again with the same dst to resume; a file
// with the wrong content is emptied and ErrInvalid. ErrGone: the remote does
// not have it.
func (c *Client) Download(ctx context.Context, digest string, dst *os.File) error {
	if !isDigest(digest) {
		return fmt.Errorf("%w: %q is no digest", ErrInvalid, digest)
	}

	if _, err := dst.Seek(0, io.SeekStart); err != nil {
		return fmt.Errorf("replica: file %s: %w", digest, err)
	}

	hash := sha256.New()

	offset, err := io.Copy(hash, dst)
	if err != nil {
		return fmt.Errorf("replica: file %s: %w", digest, err)
	}

	if hex.EncodeToString(hash.Sum(nil)) == digest {
		return nil
	}

	if err := c.downloadFrom(ctx, digest, offset, io.MultiWriter(dst, hash)); err != nil {
		return err
	}

	if hex.EncodeToString(hash.Sum(nil)) == digest {
		return nil
	}

	if err := dst.Truncate(0); err != nil {
		return fmt.Errorf("replica: file %s: %w", digest, err)
	}

	return fmt.Errorf("%w: file %s has other content", ErrInvalid, digest)
}

func (c *Client) downloadFrom(ctx context.Context, digest string, offset int64, dst io.Writer) error {
	header := http.Header{}
	if offset > 0 {
		header.Set("Range", fmt.Sprintf("bytes=%d-", offset))
	}

	res, err := c.do(ctx, "files/"+digest, nil, header)
	if err != nil {
		return err
	}
	defer func() { _ = res.Body.Close() }()

	want := http.StatusOK
	if offset > 0 {
		want = http.StatusPartialContent
	}

	// The file is no longer than what dst holds, which is not its content:
	// nothing to add, and the check of the whole fails.
	if res.StatusCode == http.StatusRequestedRangeNotSatisfiable {
		return nil
	}

	if err := checkStatus(res, "files", want); err != nil {
		return err
	}

	if _, err := io.Copy(dst, res.Body); err != nil {
		return fmt.Errorf("replica: downloading %s: %w", digest, err)
	}

	return nil
}
