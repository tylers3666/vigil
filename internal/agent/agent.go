// Package agent wires inputs, parsers and the shipper together.
package agent

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"sync"

	"github.com/tylers3666/vigil/internal/agent/config"
	"github.com/tylers3666/vigil/internal/agent/parse"
	"github.com/tylers3666/vigil/internal/agent/ship"
	"github.com/tylers3666/vigil/internal/agent/state"
	"github.com/tylers3666/vigil/internal/agent/tail"
	"github.com/tylers3666/vigil/internal/agent/winlog"
)

// Run starts every input and the shipper, and blocks until ctx is cancelled.
func Run(ctx context.Context, cfg *config.Config, log *slog.Logger) error {
	if err := os.MkdirAll(cfg.StateDir, 0o750); err != nil {
		return fmt.Errorf("create state_dir: %w", err)
	}
	positions, err := state.Open(filepath.Join(cfg.StateDir, "positions.json"))
	if err != nil {
		return err
	}
	spool, err := ship.OpenSpool(filepath.Join(cfg.StateDir, "spool"), cfg.Output.MaxSpoolBytes)
	if err != nil {
		return fmt.Errorf("open spool: %w", err)
	}

	var sink ship.Sink
	switch cfg.Output.Type {
	case "stdout":
		sink = &ship.StdoutSink{W: os.Stdout}
	default:
		sink = ship.NewHTTPSink(cfg.Output.URL, cfg.Output.APIKey, cfg.Output.Timeout)
	}

	items := make(chan ship.Item, cfg.Output.BatchSize)
	shipper := &ship.Shipper{
		AgentID:       cfg.AgentID,
		BatchSize:     cfg.Output.BatchSize,
		FlushInterval: cfg.Output.FlushInterval,
		Spool:         spool,
		Sink:          sink,
		Positions:     positions,
		Log:           log.With("component", "shipper"),
	}

	var inputs sync.WaitGroup
	for _, in := range cfg.Inputs {
		for _, path := range in.Paths {
			if err := startFileInput(ctx, &inputs, cfg, in, path, positions, items, log); err != nil {
				return err
			}
		}
		for _, ch := range in.Channels {
			startWinlogInput(ctx, &inputs, cfg, in, ch, positions, items, log)
		}
	}

	// Close items once every input has stopped, so the shipper flushes and exits.
	go func() {
		inputs.Wait()
		close(items)
	}()

	log.Info("agent running", "agent_id", cfg.AgentID, "inputs", len(cfg.Inputs), "output", cfg.Output.Type)
	shipper.Run(context.WithoutCancel(ctx), items)
	log.Info("agent stopped")
	return nil
}

func startFileInput(ctx context.Context, wg *sync.WaitGroup, cfg *config.Config, in config.Input,
	path string, positions *state.Store, items chan<- ship.Item, log *slog.Logger) error {
	parser, err := parse.New(in.Parser, parse.Context{
		AgentID:    cfg.AgentID,
		Hostname:   cfg.Hostname,
		OS:         runtime.GOOS,
		SourceType: "file",
		SourceName: path,
	})
	if err != nil {
		return err
	}

	t := &tail.Tailer{
		Path:         path,
		PollInterval: in.PollInterval,
		FromStart:    in.StartAt == "beginning",
		Log:          log.With("component", "tail", "path", path),
	}
	if p, ok := positions.Get(path); ok {
		t.Resume = &tail.Resume{FileID: p.FileID, Offset: p.Offset}
	}

	lines := make(chan tail.Line, 256)
	wg.Add(2)
	go func() {
		defer wg.Done()
		defer close(lines)
		if err := t.Run(ctx, lines); err != nil && ctx.Err() == nil {
			log.Error("tailer stopped", "path", path, "err", err)
		}
	}()
	go func() {
		defer wg.Done()
		for l := range lines {
			items <- ship.Item{
				Event:  parser.Parse(l.Text),
				Key:    path,
				Cursor: state.Position{FileID: l.FileID, Offset: l.Offset},
			}
		}
	}()
	return nil
}

// winlogPositionKind marks positions that hold an event record ID rather than
// a byte offset.
const winlogPositionKind = "record_id"

func startWinlogInput(ctx context.Context, wg *sync.WaitGroup, cfg *config.Config, in config.Input,
	channel string, positions *state.Store, items chan<- ship.Item, log *slog.Logger) {
	key := "wineventlog:" + channel
	r := &winlog.Reader{
		Channel:      channel,
		PollInterval: in.PollInterval,
		FromStart:    in.StartAt == "beginning",
		Log:          log.With("component", "winlog", "channel", channel),
	}
	if p, ok := positions.Get(key); ok && p.FileID == winlogPositionKind {
		r.AfterRecordID, r.HasResume = uint64(p.Offset), true // #nosec G115 -- record IDs fit in int64
	}
	wctx := winlog.Context{AgentID: cfg.AgentID, Hostname: cfg.Hostname}

	records := make(chan winlog.Record, 256)
	wg.Add(2)
	go func() {
		defer wg.Done()
		defer close(records)
		if err := r.Run(ctx, records); err != nil {
			log.Error("event log input stopped", "channel", channel, "err", err)
		}
	}()
	go func() {
		defer wg.Done()
		for rec := range records {
			items <- ship.Item{
				Event:  winlog.ToEvent(rec, wctx),
				Key:    key,
				Cursor: state.Position{FileID: winlogPositionKind, Offset: int64(rec.RecordID)}, // #nosec G115
			}
		}
	}()
}
