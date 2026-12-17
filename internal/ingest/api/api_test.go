package api

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/tylers3666/vigil/internal/agent/ship"
	"github.com/tylers3666/vigil/internal/ingest/store"
	"github.com/tylers3666/vigil/pkg/event"
)

var now = time.Date(2026, 12, 17, 4, 0, 0, 0, time.UTC)

func newServer(st store.Store) (*Server, *httptest.Server) {
	s := &Server{Store: st, APIKeys: []string{"key-1", "key-2"},
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Now: func() time.Time { return now }}
	return s, httptest.NewServer(s.Handler())
}

func sample(minutesAgo int) event.Event {
	e := event.New(now.Add(-time.Duration(minutesAgo) * time.Minute))
	e.Source = event.Source{Agent: "a1", Type: "file"}
	e.Category, e.Action, e.Outcome, e.Severity = event.CategoryAuth, "login", event.OutcomeFailure, 3
	e.Host = event.Host{Name: "web1"}
	e.User = &event.User{Name: "root"}
	e.Network = &event.Network{SrcIP: "203.0.113.7"}
	e.Message = "Failed password for root"
	return e
}

func gz(t *testing.T, v any) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if err := json.NewEncoder(zw).Encode(v); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func post(t *testing.T, url, key string, body []byte, gzipped bool) (*http.Response, event.IngestResponse) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, url+"/v1/events", bytes.NewReader(body))
	if key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	if gzipped {
		req.Header.Set("Content-Encoding", "gzip")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var out event.IngestResponse
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp, out
}

func search(t *testing.T, url, key, query string) (int, SearchResponse) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, url+"/v1/events?"+query, nil)
	req.Header.Set("Authorization", "Bearer "+key)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var out SearchResponse
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func TestAuthRequired(t *testing.T) {
	_, ts := newServer(store.NewMemory())
	defer ts.Close()
	body := gz(t, event.Batch{Events: []event.Event{sample(1)}})
	for _, key := range []string{"", "wrong", "key-"} {
		if resp, _ := post(t, ts.URL, key, body, true); resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("key %q: status %d, want 401", key, resp.StatusCode)
		}
	}
	if code, _ := search(t, ts.URL, "wrong", ""); code != http.StatusUnauthorized {
		t.Errorf("search with bad key: %d", code)
	}
	if resp, _ := post(t, ts.URL, "key-2", body, true); resp.StatusCode != http.StatusOK {
		t.Errorf("second key should work, got %d", resp.StatusCode)
	}
}

func TestIngestAcceptsDeduplicatesAndRejects(t *testing.T) {
	st := store.NewMemory()
	_, ts := newServer(st)
	defer ts.Close()

	good1, good2 := sample(1), sample(2)
	bad := sample(3)
	bad.Category = "nonsense"
	notUUID := sample(4)
	notUUID.ID = "123"

	resp, out := post(t, ts.URL, "key-1", gz(t, event.Batch{Agent: "a1", Events: []event.Event{good1, bad, good2, notUUID}}), true)
	if resp.StatusCode != http.StatusOK || out.Accepted != 2 || len(out.Rejected) != 2 {
		t.Fatalf("status %d, response %+v", resp.StatusCode, out)
	}
	if out.Rejected[0].Index != 1 || !strings.Contains(out.Rejected[0].Error, "category") || out.Rejected[1].Index != 3 {
		t.Fatalf("rejections = %+v", out.Rejected)
	}

	// The agent resending the same batch is harmless.
	_, out = post(t, ts.URL, "key-1", gz(t, event.Batch{Events: []event.Event{good1, good2}}), true)
	if out.Accepted != 0 || out.Duplicates != 2 {
		t.Fatalf("resend: %+v", out)
	}

	res, _ := st.Search(context.Background(), store.Query{})
	if len(res.Events) != 2 || !res.Events[0].Received.Equal(now) {
		t.Fatalf("stored: %+v", res.Events)
	}
}

func TestIngestPlainJSON(t *testing.T) {
	_, ts := newServer(store.NewMemory())
	defer ts.Close()
	b, _ := json.Marshal(event.Batch{Events: []event.Event{sample(1)}})
	if resp, out := post(t, ts.URL, "key-1", b, false); resp.StatusCode != 200 || out.Accepted != 1 {
		t.Fatalf("status %d %+v", resp.StatusCode, out)
	}
}

func TestIngestBadRequests(t *testing.T) {
	_, ts := newServer(store.NewMemory())
	defer ts.Close()
	bad := sample(1)
	bad.Host.Name = ""

	cases := []struct {
		name    string
		body    []byte
		gzipped bool
		want    int
	}{
		{"not gzip", []byte("hello"), true, http.StatusBadRequest},
		{"not json", gz(t, "just a string"), true, http.StatusBadRequest},
		{"all events invalid", gz(t, event.Batch{Events: []event.Event{bad}}), true, http.StatusBadRequest},
		{"too many events", gz(t, event.Batch{Events: make([]event.Event, MaxBatchEvents+1)}), true, http.StatusRequestEntityTooLarge},
		{"gzip bomb", gzBomb(t), true, http.StatusRequestEntityTooLarge},
	}
	for _, tc := range cases {
		if resp, _ := post(t, ts.URL, "key-1", tc.body, tc.gzipped); resp.StatusCode != tc.want {
			t.Errorf("%s: status %d, want %d", tc.name, resp.StatusCode, tc.want)
		}
	}
}

// gzBomb is small compressed but larger than MaxDecompressedBytes unpacked.
func gzBomb(t *testing.T) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	_, _ = zw.Write([]byte(`{"events":[],"agent":"`))
	chunk := bytes.Repeat([]byte("a"), 1<<20)
	for i := 0; i < MaxDecompressedBytes>>20+2; i++ {
		_, _ = zw.Write(chunk)
	}
	_, _ = zw.Write([]byte(`"}`))
	_ = zw.Close()
	return buf.Bytes()
}

type failingStore struct{ store.Store }

func (failingStore) Insert(context.Context, []event.Event) (int, error) {
	return 0, errors.New("db down")
}
func (failingStore) Ping(context.Context) error { return errors.New("db down") }

func TestStoreFailureAsksAgentToRetry(t *testing.T) {
	_, ts := newServer(failingStore{store.NewMemory()})
	defer ts.Close()
	if resp, _ := post(t, ts.URL, "key-1", gz(t, event.Batch{Events: []event.Event{sample(1)}}), true); resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("status %d, want 503", resp.StatusCode)
	}
	resp, err := http.Get(ts.URL + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("healthz %d, want 503", resp.StatusCode)
	}
}

func TestSearch(t *testing.T) {
	st := store.NewMemory()
	_, ts := newServer(st)
	defer ts.Close()
	var all []event.Event
	for i := 0; i < 5; i++ {
		all = append(all, sample(i*10)) // 0, 10, 20, 30, 40 minutes ago
	}
	all[2].Host.Name = "DESKTOP-LAB"
	if _, err := st.Insert(context.Background(), all); err != nil {
		t.Fatal(err)
	}

	code, out := search(t, ts.URL, "key-1", "since=25m")
	if code != 200 || len(out.Events) != 3 {
		t.Fatalf("since=25m: %d, %d events", code, len(out.Events))
	}
	_, out = search(t, ts.URL, "key-1", "host=desktop-lab")
	if len(out.Events) != 1 || out.Events[0].ID != all[2].ID {
		t.Fatalf("host filter: %+v", out.Events)
	}

	// Page through two at a time.
	seen := 0
	query := "limit=2"
	for {
		_, page := search(t, ts.URL, "key-1", query)
		seen += len(page.Events)
		if page.Next == "" {
			break
		}
		query = "limit=2&cursor=" + page.Next
	}
	if seen != 5 {
		t.Fatalf("paged through %d events, want 5", seen)
	}

	for _, q := range []string{"from=yesterday", "limit=0", "min_severity=high", "src_ip=nope", "cursor=bogus"} {
		if code, _ := search(t, ts.URL, "key-1", q); code != http.StatusBadRequest {
			t.Errorf("%s: status %d, want 400", q, code)
		}
	}
	if _, empty := search(t, ts.URL, "key-1", "host=nobody"); empty.Events == nil {
		t.Error("no matches should be an empty list, not null")
	}
}

// TestAgentShipsToIngest checks the agent's real HTTP sink against the real
// API, so the two sides can't drift apart.
func TestAgentShipsToIngest(t *testing.T) {
	st := store.NewMemory()
	_, ts := newServer(st)
	defer ts.Close()

	body := gz(t, event.Batch{Agent: "a1", Events: []event.Event{sample(1), sample(2)}})
	if err := ship.NewHTTPSink(ts.URL+"/v1/events", "key-1", time.Second).Send(context.Background(), body); err != nil {
		t.Fatal(err)
	}
	if err := ship.NewHTTPSink(ts.URL+"/v1/events", "bad-key", time.Second).Send(context.Background(), body); err == nil {
		t.Fatal("bad key should fail")
	}
	res, _ := st.Search(context.Background(), store.Query{})
	if len(res.Events) != 2 {
		t.Fatalf("stored %d events", len(res.Events))
	}
}
