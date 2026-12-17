//go:build windows

package winlog

import (
	"context"
	"io"
	"log/slog"
	"testing"
	"time"
)

// TestReadSystemChannel reads real events from the local System log. It runs
// in CI on a Windows runner.
func TestReadSystemChannel(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	r := &Reader{Channel: "System", FromStart: true, PollInterval: 100 * time.Millisecond,
		Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	out := make(chan Record, 16)
	errc := make(chan error, 1)
	go func() { errc <- r.Run(ctx, out) }()

	var prev uint64
	for i := 0; i < 5; i++ {
		select {
		case rec := <-out:
			if rec.RecordID <= prev {
				t.Fatalf("record IDs not increasing: %d after %d", rec.RecordID, prev)
			}
			prev = rec.RecordID
			if rec.Channel != "System" || rec.Time.IsZero() || rec.XML == "" {
				t.Fatalf("incomplete record: %+v", rec)
			}
			e := ToEvent(rec, Context{AgentID: "ci", Hostname: "ci"})
			if err := e.Validate(); err != nil {
				t.Fatalf("invalid event from record %d: %v", rec.RecordID, err)
			}
		case err := <-errc:
			t.Fatalf("reader exited: %v", err)
		case <-ctx.Done():
			t.Fatal("timed out waiting for System events")
		}
	}
}
