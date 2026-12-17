package agent

import (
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
	"testing"
	"time"

	"github.com/tylers3666/vigil/internal/agent/config"
	"github.com/tylers3666/vigil/internal/agent/ship"
	"github.com/tylers3666/vigil/pkg/event"
)

// TestEndToEnd tails a fake auth.log, ships to a fake ingest service, and
// checks that parsed events arrive and that a restart doesn't re-send them.
func TestEndToEnd(t *testing.T) {
	var (
		mu     sync.Mutex
		events []event.Event
	)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		zr, err := gzip.NewReader(r.Body)
		if err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		var b ship.Batch
		if err := json.NewDecoder(zr).Decode(&b); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		mu.Lock()
		events = append(events, b.Events...)
		mu.Unlock()
	}))
	defer ts.Close()
	// count returns the number of distinct events received. Delivery is
	// at-least-once: a batch that was delivered just as the agent stopped can
	// be sent again from the spool, with the same event IDs. Lines that were
	// re-read from the log would get new IDs, so distinct IDs catch those.
	count := func() int {
		mu.Lock()
		defer mu.Unlock()
		seen := map[string]bool{}
		for _, e := range events {
			seen[e.ID] = true
		}
		return len(seen)
	}

	dir := t.TempDir()
	logPath := filepath.Join(dir, "auth.log")
	writeLines(t, logPath,
		"Dec 17 02:15:04 web1 sshd[812]: Failed password for root from 203.0.113.7 port 51122 ssh2",
		"Dec 17 02:15:09 web1 sshd[812]: Accepted publickey for tyler from 192.0.2.10 port 50000 ssh2",
	)

	cfg := &config.Config{
		AgentID: "test-agent", Hostname: "web1", StateDir: filepath.Join(dir, "state"),
		Output: config.Output{Type: "http", URL: ts.URL, BatchSize: 10, FlushInterval: 20 * time.Millisecond,
			Timeout: time.Second, MaxSpoolBytes: 1 << 20},
		Inputs: []config.Input{{Type: "file", Paths: []string{logPath}, Parser: "auth", StartAt: "beginning",
			PollInterval: 10 * time.Millisecond}},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}

	run := func() context.CancelFunc {
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			if err := Run(ctx, cfg, slog.New(slog.NewTextHandler(io.Discard, nil))); err != nil {
				t.Error(err)
			}
			close(done)
		}()
		return func() { cancel(); <-done }
	}

	stop := run()
	waitFor(t, func() bool { return count() == 2 })
	stop()

	mu.Lock()
	first := events[0]
	mu.Unlock()
	if first.Category != event.CategoryAuth || first.Outcome != event.OutcomeFailure || first.Source.Agent != "test-agent" {
		t.Fatalf("unexpected first event: %+v", first)
	}

	// Restart: only the new line should be sent.
	writeLines(t, logPath, "Dec 17 02:16:00 web1 sudo:    tyler : TTY=pts/0 ; PWD=/home/tyler ; USER=root ; COMMAND=/bin/id")
	stop = run()
	defer stop()
	waitFor(t, func() bool { return count() >= 3 })
	time.Sleep(100 * time.Millisecond)
	if n := count(); n != 3 {
		t.Fatalf("got %d distinct events after restart, want 3 (lines were re-read)", n)
	}
}

func writeLines(t *testing.T, path string, lines ...string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	for _, l := range lines {
		if _, err := f.WriteString(l + "\n"); err != nil {
			t.Fatal(err)
		}
	}
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("timed out")
}
