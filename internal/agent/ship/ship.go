package ship

import (
	"context"
	"log/slog"
	"math/rand/v2"
	"os"
	"time"

	"github.com/tylers3666/vigil/internal/agent/state"
	"github.com/tylers3666/vigil/pkg/event"
)

// Item is an event plus the read position just past it.
type Item struct {
	Event  event.Event
	Key    string // source key, e.g. the file path
	Cursor state.Position
}

// Committer saves read positions once their events are safely spooled.
type Committer interface {
	Commit(map[string]state.Position) error
}

// Shipper batches items, spools them and delivers them through a Sink.
type Shipper struct {
	AgentID       string
	BatchSize     int
	FlushInterval time.Duration
	Spool         *Spool
	Sink          Sink
	Positions     Committer
	Log           *slog.Logger

	// Backoff bounds for retrying failed sends.
	MinBackoff, MaxBackoff time.Duration

	wake chan struct{}
}

// Run batches items from in until in is closed or ctx is cancelled. It also
// runs the sender. It returns once both have stopped.
func (s *Shipper) Run(ctx context.Context, in <-chan Item) {
	if s.Log == nil {
		s.Log = slog.Default()
	}
	if s.MinBackoff == 0 {
		s.MinBackoff = time.Second
	}
	if s.MaxBackoff == 0 {
		s.MaxBackoff = time.Minute
	}
	s.wake = make(chan struct{}, 1)

	senderCtx, stopSender := context.WithCancel(ctx)
	senderDone := make(chan struct{})
	go func() {
		defer close(senderDone)
		s.send(senderCtx)
	}()

	s.batch(ctx, in)
	stopSender()
	<-senderDone
}

// batch groups items and spools each batch.
func (s *Shipper) batch(ctx context.Context, in <-chan Item) {
	ticker := time.NewTicker(s.FlushInterval)
	defer ticker.Stop()

	var (
		events  []event.Event
		cursors = map[string]state.Position{}
	)
	flush := func() {
		if len(events) == 0 {
			return
		}
		dropped, err := s.Spool.Write(Batch{Agent: s.AgentID, SentAt: time.Now().UTC(), Events: events})
		if err != nil {
			// Don't save positions: the lines will be re-read after a restart.
			s.Log.Error("spool write failed; events will be re-read on restart", "events", len(events), "err", err)
		} else {
			if dropped > 0 {
				s.Log.Warn("spool full; dropped oldest batches", "batches", dropped)
			}
			if err := s.Positions.Commit(cursors); err != nil {
				s.Log.Error("saving positions failed", "err", err)
			}
			s.notify()
		}
		events = nil
		cursors = map[string]state.Position{}
	}

	for {
		select {
		case it, ok := <-in:
			if !ok {
				flush()
				return
			}
			events = append(events, it.Event)
			if it.Key != "" {
				cursors[it.Key] = it.Cursor // items from one source arrive in order
			}
			if len(events) >= s.BatchSize {
				flush()
			}
		case <-ticker.C:
			flush()
		case <-ctx.Done():
			flush()
			return
		}
	}
}

func (s *Shipper) notify() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// send delivers spooled batches oldest first until ctx is cancelled.
func (s *Shipper) send(ctx context.Context) {
	backoff := s.MinBackoff
	for {
		path, err := s.Spool.Oldest()
		if err != nil {
			s.Log.Error("reading spool failed", "err", err)
		}
		if path == "" {
			select {
			case <-ctx.Done():
				return
			case <-s.wake:
			case <-time.After(5 * time.Second):
			}
			continue
		}

		body, err := os.ReadFile(path) // #nosec G304 -- path comes from our own spool directory
		if err == nil {
			err = s.Sink.Send(ctx, body)
		}
		switch {
		case err == nil:
			backoff = s.MinBackoff
			if err := s.Spool.Done(path); err != nil {
				s.Log.Error("removing delivered batch failed", "path", path, "err", err)
			}
			continue
		case isPermanent(err):
			s.Log.Error("batch rejected; moved to spool/rejected", "path", path, "err", err)
			if err := s.Spool.Reject(path); err != nil {
				s.Log.Error("moving rejected batch failed", "path", path, "err", err)
			}
			continue
		case ctx.Err() != nil:
			return
		}

		wait := jitter(backoff)
		s.Log.Warn("send failed; will retry", "err", err, "retry_in", wait.Round(time.Millisecond), "spooled", s.Spool.Len())
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		backoff = min(backoff*2, s.MaxBackoff)
	}
}

// jitter returns d plus or minus up to 20%, so many agents don't retry in sync.
func jitter(d time.Duration) time.Duration {
	f := 0.8 + 0.4*rand.Float64() // #nosec G404 -- not security sensitive
	return time.Duration(float64(d) * f)
}
