package ship

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"
)

// Sink delivers one gzipped JSON batch.
type Sink interface {
	Send(ctx context.Context, gzBody []byte) error
}

// PermanentError means retrying won't help (for example, the server rejected
// the batch as invalid). The batch is set aside instead of retried.
type PermanentError struct{ Err error }

func (e PermanentError) Error() string { return e.Err.Error() }
func (e PermanentError) Unwrap() error { return e.Err }

// HTTPSink POSTs batches to the ingest service.
type HTTPSink struct {
	URL    string
	APIKey string
	Client *http.Client
}

// NewHTTPSink returns an HTTPSink with a sensible client.
func NewHTTPSink(url, apiKey string, timeout time.Duration) *HTTPSink {
	return &HTTPSink{URL: url, APIKey: apiKey, Client: &http.Client{Timeout: timeout}}
}

// Send implements Sink.
func (s *HTTPSink) Send(ctx context.Context, gzBody []byte) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.URL, bytes.NewReader(gzBody))
	if err != nil {
		return PermanentError{err}
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Content-Encoding", "gzip")
	req.Header.Set("User-Agent", "vigil-agent")
	if s.APIKey != "" {
		req.Header.Set("Authorization", "Bearer "+s.APIKey)
	}
	resp, err := s.Client.Do(req)
	if err != nil {
		return err // network errors are worth retrying
	}
	defer func() { _ = resp.Body.Close() }()
	msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))

	switch {
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		return nil
	case resp.StatusCode == http.StatusRequestTimeout, resp.StatusCode == http.StatusTooManyRequests,
		resp.StatusCode == http.StatusUnauthorized, resp.StatusCode == http.StatusForbidden,
		resp.StatusCode >= 500:
		// Auth errors are retried too: fixing the API key shouldn't lose data.
		return fmt.Errorf("ingest returned %d: %s", resp.StatusCode, bytes.TrimSpace(msg))
	default:
		return PermanentError{fmt.Errorf("ingest rejected batch with %d: %s", resp.StatusCode, bytes.TrimSpace(msg))}
	}
}

// StdoutSink prints each event as one JSON line. Handy for trying the agent
// out before the ingest service is running.
type StdoutSink struct {
	W  io.Writer
	mu sync.Mutex
}

// Send implements Sink.
func (s *StdoutSink) Send(_ context.Context, gzBody []byte) error {
	zr, err := gzip.NewReader(bytes.NewReader(gzBody))
	if err != nil {
		return PermanentError{err}
	}
	var b Batch
	if err := json.NewDecoder(zr).Decode(&b); err != nil {
		return PermanentError{err}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	enc := json.NewEncoder(s.W)
	for _, e := range b.Events {
		if err := enc.Encode(e); err != nil {
			return err
		}
	}
	return nil
}

// isPermanent reports whether err is a PermanentError.
func isPermanent(err error) bool {
	var pe PermanentError
	return errors.As(err, &pe)
}
