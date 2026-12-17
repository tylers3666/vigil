// Package tail follows a log file the way `tail -F` does: it keeps reading as
// lines are appended, survives the file being rotated or truncated, and can
// resume from a saved position after a restart.
//
// It polls instead of using filesystem notifications so it behaves the same
// on Linux, Windows and WSL mounts, where inotify is unreliable.
package tail

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"time"
)

// MaxLineBytes caps a single line. Longer lines are split.
const MaxLineBytes = 1 << 20

// Line is one complete line read from a file.
type Line struct {
	Path   string
	Text   string
	FileID string
	Offset int64 // byte offset just past this line; resume here
}

// Tailer follows one file.
type Tailer struct {
	Path         string
	PollInterval time.Duration
	// Resume, if set, is where a previous run stopped.
	Resume *Resume
	// FromStart reads existing content when there is no matching Resume.
	// Otherwise the tailer starts at the current end of the file.
	FromStart bool
	Log       *slog.Logger
}

// Resume is a saved read position.
type Resume struct {
	FileID string
	Offset int64
}

type openFile struct {
	f       *os.File
	id      string
	offset  int64
	partial []byte
}

// Run follows the file, sending complete lines to out until ctx is cancelled.
func (t *Tailer) Run(ctx context.Context, out chan<- Line) error {
	if t.Log == nil {
		t.Log = slog.Default()
	}
	log := t.Log
	poll := t.PollInterval
	if poll <= 0 {
		poll = time.Second
	}

	var cur *openFile
	defer func() {
		if cur != nil {
			_ = cur.f.Close()
		}
	}()
	firstOpen := true
	buf := make([]byte, 64<<10)

	for {
		if cur == nil {
			of, err := t.open(firstOpen)
			switch {
			case errors.Is(err, fs.ErrNotExist):
				// Wait for the file to appear. When it does, it is new, so
				// read it from the start.
				firstOpen = false
			case err != nil:
				log.Warn("open failed", "path", t.Path, "err", err)
			default:
				cur = of
				firstOpen = false
				log.Info("tailing", "path", t.Path, "file_id", cur.id, "offset", cur.offset)
			}
		}

		if cur != nil {
			if err := t.readAvailable(ctx, cur, buf, out); err != nil {
				return err
			}
			rotated, err := t.checkRotation(cur)
			if err != nil {
				log.Warn("stat failed", "path", t.Path, "err", err)
			}
			if rotated {
				// Everything up to EOF of the old file has been read.
				log.Info("file rotated", "path", t.Path)
				_ = cur.f.Close()
				cur = nil
				continue // open the new file right away
			}
		}

		select {
		case <-ctx.Done():
			return nil
		case <-time.After(poll):
		}
	}
}

// open opens the file and seeks to where reading should start.
func (t *Tailer) open(firstOpen bool) (*openFile, error) {
	f, err := openShared(t.Path)
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	of := &openFile{f: f, id: fileID(t.Path, fi)}

	switch {
	case firstOpen && t.Resume != nil && t.Resume.FileID == of.id && t.Resume.Offset <= fi.Size():
		of.offset = t.Resume.Offset // same file as last run
	case firstOpen && t.Resume == nil && !t.FromStart:
		of.offset = fi.Size() // fresh install: only new lines
	default:
		of.offset = 0 // a new file (rotated while we were stopped, or since)
	}
	if _, err := f.Seek(of.offset, io.SeekStart); err != nil {
		_ = f.Close()
		return nil, err
	}
	return of, nil
}

// readAvailable reads to EOF, emitting each complete line.
func (t *Tailer) readAvailable(ctx context.Context, cur *openFile, buf []byte, out chan<- Line) error {
	for {
		n, err := cur.f.Read(buf)
		if n > 0 {
			if sendErr := t.split(ctx, cur, buf[:n], out); sendErr != nil {
				return sendErr
			}
		}
		if errors.Is(err, io.EOF) || n == 0 {
			return nil
		}
		if err != nil {
			t.Log.Warn("read failed", "path", t.Path, "err", err)
			return nil
		}
	}
}

// split appends chunk to the pending partial line and emits complete lines.
func (t *Tailer) split(ctx context.Context, cur *openFile, chunk []byte, out chan<- Line) error {
	for len(chunk) > 0 {
		i := bytes.IndexByte(chunk, '\n')
		if i < 0 {
			cur.partial = append(cur.partial, chunk...)
			if len(cur.partial) >= MaxLineBytes {
				cur.offset += int64(len(cur.partial))
				if err := t.emit(ctx, cur, cur.partial, out); err != nil {
					return err
				}
				cur.partial = cur.partial[:0]
			}
			return nil
		}
		line := chunk[:i]
		if len(cur.partial) > 0 {
			line = append(cur.partial, line...)
		}
		cur.offset += int64(len(line) + 1)
		cur.partial = cur.partial[:0]
		chunk = chunk[i+1:]
		if err := t.emit(ctx, cur, line, out); err != nil {
			return err
		}
	}
	return nil
}

func (t *Tailer) emit(ctx context.Context, cur *openFile, line []byte, out chan<- Line) error {
	line = bytes.TrimSuffix(line, []byte("\r"))
	if len(line) == 0 {
		return nil
	}
	select {
	case out <- Line{Path: t.Path, Text: string(line), FileID: cur.id, Offset: cur.offset}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// checkRotation reports whether the path now points at a different file.
// It also handles in-place truncation by rewinding to the start.
func (t *Tailer) checkRotation(cur *openFile) (bool, error) {
	fi, err := os.Stat(t.Path)
	if errors.Is(err, fs.ErrNotExist) {
		return true, nil // moved away; a new one will appear
	}
	if err != nil {
		return false, err
	}
	if id := fileID(t.Path, fi); id != cur.id {
		return true, nil
	}
	if fi.Size() < cur.offset {
		t.Log.Info("file truncated", "path", t.Path)
		if _, err := cur.f.Seek(0, io.SeekStart); err != nil {
			return false, err
		}
		cur.offset = 0
		cur.partial = cur.partial[:0]
	}
	return false, nil
}
