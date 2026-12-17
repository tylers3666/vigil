// Package api is the ingest service's HTTP interface.
//
//	POST /v1/events   receive a batch from an agent
//	GET  /v1/events   search stored events
//	GET  /healthz     liveness and database check
package api

import (
	"compress/gzip"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/tylers3666/vigil/internal/ingest/store"
	"github.com/tylers3666/vigil/internal/version"
	"github.com/tylers3666/vigil/pkg/event"
)

// Limits protect the service from oversized or malicious requests.
const (
	MaxBodyBytes         = 10 << 20 // as sent (usually gzipped)
	MaxDecompressedBytes = 64 << 20
	MaxBatchEvents       = 10000
)

// Server holds the API's dependencies.
type Server struct {
	Store   store.Store
	APIKeys []string // any of these may be sent as "Authorization: Bearer <key>"
	Log     *slog.Logger
	Now     func() time.Time
}

// Handler returns the HTTP handler with logging applied.
func (s *Server) Handler() http.Handler {
	if s.Now == nil {
		s.Now = time.Now
	}
	if s.Log == nil {
		s.Log = slog.Default()
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.health)
	mux.Handle("POST /v1/events", s.auth(http.HandlerFunc(s.ingest)))
	mux.Handle("GET /v1/events", s.auth(http.HandlerFunc(s.search)))
	return s.logRequests(mux)
}

func (s *Server) health(w http.ResponseWriter, r *http.Request) {
	status, code := "ok", http.StatusOK
	if err := s.Store.Ping(r.Context()); err != nil {
		status, code = "database unavailable", http.StatusServiceUnavailable
	}
	writeJSON(w, code, map[string]string{"status": status, "version": version.Version})
}

// auth requires a valid API key when keys are configured.
func (s *Server) auth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(s.APIKeys) > 0 {
			token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
			if !ok || !s.validKey(token) {
				w.Header().Set("WWW-Authenticate", `Bearer realm="vigil"`)
				writeError(w, http.StatusUnauthorized, "missing or invalid API key")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) validKey(token string) bool {
	valid := false
	for _, k := range s.APIKeys {
		// Compare against every key in constant time so timing doesn't leak which matched.
		if subtle.ConstantTimeCompare([]byte(token), []byte(k)) == 1 {
			valid = true
		}
	}
	return valid
}

var uuidRe = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

func (s *Server) ingest(w http.ResponseWriter, r *http.Request) {
	body := http.MaxBytesReader(w, r.Body, MaxBodyBytes)
	var reader io.Reader = body
	switch enc := r.Header.Get("Content-Encoding"); enc {
	case "gzip":
		zr, err := gzip.NewReader(body)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid gzip body")
			return
		}
		defer func() { _ = zr.Close() }()
		reader = zr
	case "", "identity":
	default:
		writeError(w, http.StatusUnsupportedMediaType, "unsupported Content-Encoding "+enc)
		return
	}
	limited := &io.LimitedReader{R: reader, N: MaxDecompressedBytes + 1}

	var batch event.Batch
	if err := json.NewDecoder(limited).Decode(&batch); err != nil {
		var tooBig *http.MaxBytesError
		switch {
		case errors.As(err, &tooBig), limited.N <= 0:
			writeError(w, http.StatusRequestEntityTooLarge, "batch too large")
		default:
			writeError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		}
		return
	}
	if len(batch.Events) > MaxBatchEvents {
		writeError(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("batch has %d events; the limit is %d", len(batch.Events), MaxBatchEvents))
		return
	}

	now := s.Now().UTC()
	resp := event.IngestResponse{}
	valid := make([]event.Event, 0, len(batch.Events))
	for i, e := range batch.Events {
		err := e.Validate()
		if err == nil && !uuidRe.MatchString(e.ID) {
			err = errors.New("id must be a UUID")
		}
		if err != nil {
			resp.Rejected = append(resp.Rejected, event.Rejection{Index: i, ID: e.ID, Error: err.Error()})
			continue
		}
		e.Received = now
		valid = append(valid, e)
	}
	if len(valid) == 0 && len(resp.Rejected) > 0 {
		// Nothing usable: a 4xx tells the agent not to retry this batch.
		writeJSON(w, http.StatusBadRequest, resp)
		return
	}

	inserted, err := s.Store.Insert(r.Context(), valid)
	if err != nil {
		s.Log.Error("store insert failed", "err", err, "events", len(valid))
		// 503 makes the agent keep the batch and retry later.
		writeError(w, http.StatusServiceUnavailable, "storage unavailable")
		return
	}
	resp.Accepted = inserted
	resp.Duplicates = len(valid) - inserted
	if len(resp.Rejected) > 0 {
		s.Log.Warn("rejected events in batch", "agent", batch.Agent, "rejected", len(resp.Rejected), "first_error", resp.Rejected[0].Error)
	}
	writeJSON(w, http.StatusOK, resp)
}

// SearchResponse is the body of GET /v1/events.
type SearchResponse struct {
	Events []event.Event `json:"events"`
	Next   string        `json:"next,omitempty"` // pass as ?cursor= for the next page
}

func (s *Server) search(w http.ResponseWriter, r *http.Request) {
	q, err := parseQuery(r, s.Now())
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	res, err := s.Store.Search(r.Context(), q)
	if err != nil {
		s.Log.Error("search failed", "err", err)
		writeError(w, http.StatusInternalServerError, "search failed")
		return
	}
	out := SearchResponse{Events: res.Events}
	if out.Events == nil {
		out.Events = []event.Event{}
	}
	if res.Next != nil {
		out.Next = res.Next.String()
	}
	writeJSON(w, http.StatusOK, out)
}

// parseQuery reads search filters from the URL. Times accept RFC 3339 or a
// duration relative to now ("15m", "24h"); "since" is a shorthand for from.
func parseQuery(r *http.Request, now time.Time) (store.Query, error) {
	v := r.URL.Query()
	q := store.Query{
		Agent: v.Get("agent"), Host: v.Get("host"), User: v.Get("user"),
		Category: v.Get("category"), Action: v.Get("action"), Outcome: v.Get("outcome"),
		SrcIP: v.Get("src_ip"), Text: v.Get("q"),
	}
	var err error
	from := v.Get("from")
	if from == "" {
		from = v.Get("since")
	}
	if q.From, err = parseTime(from, now); err != nil {
		return q, fmt.Errorf("from: %w", err)
	}
	if q.To, err = parseTime(v.Get("to"), now); err != nil {
		return q, fmt.Errorf("to: %w", err)
	}
	if s := v.Get("min_severity"); s != "" {
		if q.MinSeverity, err = strconv.Atoi(s); err != nil {
			return q, errors.New("min_severity must be a number")
		}
	}
	if s := v.Get("limit"); s != "" {
		if q.Limit, err = strconv.Atoi(s); err != nil || q.Limit < 1 {
			return q, errors.New("limit must be a positive number")
		}
	}
	if s := v.Get("cursor"); s != "" {
		if q.Before, err = store.ParseCursor(s); err != nil {
			return q, err
		}
	}
	if q.SrcIP != "" && !validIP(q.SrcIP) {
		return q, fmt.Errorf("src_ip %q is not an IP address", q.SrcIP)
	}
	return q, nil
}

func parseTime(s string, now time.Time) (time.Time, error) {
	if s == "" {
		return time.Time{}, nil
	}
	if d, err := time.ParseDuration(s); err == nil {
		return now.Add(-d), nil
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}, errors.New("use RFC 3339 (2026-12-17T02:00:00Z) or a duration like 24h")
	}
	return t, nil
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(code int) {
	r.status = code
	r.ResponseWriter.WriteHeader(code)
}

func (s *Server) logRequests(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)
		if r.URL.Path == "/healthz" && rec.status == http.StatusOK {
			return // keep health checks out of the log
		}
		s.Log.Info("request", "method", r.Method, "path", r.URL.Path, "status", rec.status,
			"duration_ms", time.Since(start).Milliseconds(), "remote", r.RemoteAddr)
	})
}
