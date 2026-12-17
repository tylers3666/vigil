package tail

import (
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func appendTo(t *testing.T, path, s string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(s); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

func start(t *testing.T, tl *Tailer) (<-chan Line, context.CancelFunc) {
	t.Helper()
	tl.PollInterval = 10 * time.Millisecond
	tl.Log = slog.New(slog.NewTextHandler(io.Discard, nil))
	ctx, cancel := context.WithCancel(context.Background())
	out := make(chan Line, 100)
	go func() { _ = tl.Run(ctx, out) }()
	t.Cleanup(cancel)
	return out, cancel
}

func expect(t *testing.T, out <-chan Line, want ...string) []Line {
	t.Helper()
	var got []Line
	for _, w := range want {
		select {
		case l := <-out:
			if l.Text != w {
				t.Fatalf("got line %q, want %q", l.Text, w)
			}
			got = append(got, l)
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out waiting for %q", w)
		}
	}
	return got
}

func expectNothing(t *testing.T, out <-chan Line) {
	t.Helper()
	select {
	case l := <-out:
		t.Fatalf("unexpected line %q", l.Text)
	case <-time.After(100 * time.Millisecond):
	}
}

func TestFromStartReadsExistingAndNewLines(t *testing.T) {
	path := filepath.Join(t.TempDir(), "app.log")
	appendTo(t, path, "one\ntwo\r\n")
	out, _ := start(t, &Tailer{Path: path, FromStart: true})
	expect(t, out, "one", "two")
	appendTo(t, path, "three\n")
	expect(t, out, "three")
}

func TestDefaultStartsAtEnd(t *testing.T) {
	path := filepath.Join(t.TempDir(), "app.log")
	appendTo(t, path, "old\n")
	out, _ := start(t, &Tailer{Path: path})
	time.Sleep(50 * time.Millisecond)
	appendTo(t, path, "new\n")
	expect(t, out, "new")
}

func TestPartialLineWaitsForNewline(t *testing.T) {
	path := filepath.Join(t.TempDir(), "app.log")
	appendTo(t, path, "")
	out, _ := start(t, &Tailer{Path: path, FromStart: true})
	appendTo(t, path, "hel")
	expectNothing(t, out)
	appendTo(t, path, "lo\n")
	lines := expect(t, out, "hello")
	if lines[0].Offset != 6 {
		t.Fatalf("offset = %d, want 6", lines[0].Offset)
	}
}

func TestWaitsForMissingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "later.log")
	out, _ := start(t, &Tailer{Path: path})
	time.Sleep(30 * time.Millisecond)
	appendTo(t, path, "appeared\n")
	expect(t, out, "appeared")
}

func TestFollowsRotation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "app.log")
	appendTo(t, path, "a\n")
	out, _ := start(t, &Tailer{Path: path, FromStart: true})
	expect(t, out, "a")

	appendTo(t, path, "b\n") // written just before rotation
	if err := os.Rename(path, path+".1"); err != nil {
		t.Fatal(err)
	}
	appendTo(t, path, "c\n")
	expect(t, out, "b", "c")
}

func TestHandlesTruncation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "app.log")
	appendTo(t, path, "first line\n")
	out, _ := start(t, &Tailer{Path: path, FromStart: true})
	expect(t, out, "first line")
	if err := os.Truncate(path, 0); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	appendTo(t, path, "x\n")
	expect(t, out, "x")
}

func TestResumeFromSavedPosition(t *testing.T) {
	path := filepath.Join(t.TempDir(), "app.log")
	appendTo(t, path, "one\ntwo\n")
	out, cancel := start(t, &Tailer{Path: path, FromStart: true})
	lines := expect(t, out, "one", "two")
	cancel()

	appendTo(t, path, "three\n")
	last := lines[len(lines)-1]
	out2, _ := start(t, &Tailer{Path: path, Resume: &Resume{FileID: last.FileID, Offset: last.Offset}})
	expect(t, out2, "three")
	expectNothing(t, out2)
}

func TestResumeIgnoredForDifferentFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "app.log")
	appendTo(t, path, "fresh\n")
	out, _ := start(t, &Tailer{Path: path, Resume: &Resume{FileID: "not-this-file", Offset: 3}})
	expect(t, out, "fresh")
}
