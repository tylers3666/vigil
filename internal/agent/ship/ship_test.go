package ship

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tylers3666/vigil/internal/agent/state"
	"github.com/tylers3666/vigil/pkg/event"
)

type memCommitter struct {
	mu  sync.Mutex
	pos map[string]state.Position
}

func (m *memCommitter) Commit(u map[string]state.Position) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.pos == nil {
		m.pos = map[string]state.Position{}
	}
	for k, v := range u {
		m.pos[k] = v
	}
	return nil
}

func (m *memCommitter) get(k string) state.Position {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.pos[k]
}

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func newShipper(t *testing.T, sink Sink, batchSize int) (*Shipper, *memCommitter) {
	t.Helper()
	sp, err := OpenSpool(t.TempDir(), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	c := &memCommitter{}
	return &Shipper{
		AgentID: "a1", BatchSize: batchSize, FlushInterval: 20 * time.Millisecond,
		Spool: sp, Sink: sink, Positions: c, Log: quiet(),
		MinBackoff: 10 * time.Millisecond, MaxBackoff: 40 * time.Millisecond,
	}, c
}

func item(i int) Item {
	e := event.New(time.Now())
	e.Action = "log"
	e.Message = string(rune('a' + i))
	return Item{Event: e, Key: "/var/log/x", Cursor: state.Position{FileID: "f", Offset: int64(i + 1)}}
}

// ingest is a fake ingest service that records the batches it receives.
type ingest struct {
	mu      sync.Mutex
	batches []Batch
	status  atomic.Int32 // response status; 0 means 200
	auth    string
}

func (in *ingest) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if st := in.status.Load(); st != 0 {
		w.WriteHeader(int(st))
		return
	}
	zr, err := gzip.NewReader(r.Body)
	if err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	var b Batch
	if err := json.NewDecoder(zr).Decode(&b); err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	in.mu.Lock()
	in.batches = append(in.batches, b)
	in.auth = r.Header.Get("Authorization")
	in.mu.Unlock()
}

func (in *ingest) count() int {
	in.mu.Lock()
	defer in.mu.Unlock()
	n := 0
	for _, b := range in.batches {
		n += len(b.Events)
	}
	return n
}

func eventually(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("condition not met in time")
}

func TestDeliversBatchesAndCommitsPositions(t *testing.T) {
	srv := &ingest{}
	ts := httptest.NewServer(srv)
	defer ts.Close()

	s, commits := newShipper(t, NewHTTPSink(ts.URL, "secret", time.Second), 3)
	in := make(chan Item)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { s.Run(ctx, in); close(done) }()

	for i := 0; i < 7; i++ {
		in <- item(i)
	}
	eventually(t, func() bool { return srv.count() == 7 })
	eventually(t, func() bool { return s.Spool.Len() == 0 })
	if got := commits.get("/var/log/x").Offset; got != 7 {
		t.Errorf("committed offset = %d, want 7", got)
	}
	if srv.auth != "Bearer secret" {
		t.Errorf("auth header = %q", srv.auth)
	}
	cancel()
	<-done
}

func TestRetriesUntilIngestRecovers(t *testing.T) {
	srv := &ingest{}
	srv.status.Store(http.StatusServiceUnavailable)
	ts := httptest.NewServer(srv)
	defer ts.Close()

	s, _ := newShipper(t, NewHTTPSink(ts.URL, "", time.Second), 2)
	in := make(chan Item)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go s.Run(ctx, in)

	in <- item(0)
	in <- item(1)
	eventually(t, func() bool { return s.Spool.Len() == 1 })
	time.Sleep(50 * time.Millisecond)
	if srv.count() != 0 {
		t.Fatal("nothing should be delivered while ingest is down")
	}

	srv.status.Store(0)
	eventually(t, func() bool { return srv.count() == 2 && s.Spool.Len() == 0 })
}

func TestRejectedBatchIsSetAside(t *testing.T) {
	srv := &ingest{}
	srv.status.Store(http.StatusBadRequest)
	ts := httptest.NewServer(srv)
	defer ts.Close()

	s, _ := newShipper(t, NewHTTPSink(ts.URL, "", time.Second), 1)
	in := make(chan Item)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go s.Run(ctx, in)

	in <- item(0)
	eventually(t, func() bool {
		rejected, _ := os.ReadDir(filepath.Join(s.Spool.dir, "rejected"))
		return len(rejected) == 1 && s.Spool.Len() == 0
	})
}

func TestSpoolSurvivesRestart(t *testing.T) {
	dir := t.TempDir()
	sp, _ := OpenSpool(dir, 1<<20)
	if _, err := sp.Write(Batch{Agent: "a1", Events: []event.Event{item(0).Event}}); err != nil {
		t.Fatal(err)
	}

	// A "restarted" agent with a fresh Spool on the same dir delivers it.
	srv := &ingest{}
	ts := httptest.NewServer(srv)
	defer ts.Close()
	sp2, _ := OpenSpool(dir, 1<<20)
	s := &Shipper{AgentID: "a1", BatchSize: 10, FlushInterval: time.Hour, Spool: sp2,
		Sink: NewHTTPSink(ts.URL, "", time.Second), Positions: &memCommitter{}, Log: quiet()}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go s.Run(ctx, make(chan Item))
	eventually(t, func() bool { return srv.count() == 1 })
}

func TestSpoolDropsOldestWhenFull(t *testing.T) {
	sp, _ := OpenSpool(t.TempDir(), 1) // tiny limit: keep only the newest
	for i := 0; i < 3; i++ {
		if _, err := sp.Write(Batch{Events: []event.Event{item(i).Event}}); err != nil {
			t.Fatal(err)
		}
	}
	if n := sp.Len(); n != 1 {
		t.Fatalf("spool has %d batches, want 1", n)
	}
}

func TestStdoutSink(t *testing.T) {
	var out bytes.Buffer
	sink := &StdoutSink{W: &out}
	s, _ := newShipper(t, sink, 2)
	in := make(chan Item)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go s.Run(ctx, in)
	in <- item(0)
	in <- item(1)
	eventually(t, func() bool {
		sink.mu.Lock()
		defer sink.mu.Unlock()
		return bytes.Count(out.Bytes(), []byte("\n")) == 2
	})
}
