// Package ship gets events off the host reliably.
//
// Events are grouped into batches, and each batch is written to an on-disk
// spool before its read positions are saved. A sender then delivers spooled
// batches oldest first and deletes each one only after the ingest service
// accepts it. If the agent crashes or the network is down, nothing that was
// read is lost: it is either still in the spool or will be re-read from the
// last saved position.
package ship

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/tylers3666/vigil/pkg/event"
)

// Batch is the JSON body sent to the ingest service.
type Batch struct {
	Agent  string        `json:"agent"`
	SentAt time.Time     `json:"sent_at"`
	Events []event.Event `json:"events"`
}

const spoolExt = ".json.gz"

// Spool is a directory of gzipped batch files, named so they sort oldest first.
type Spool struct {
	dir      string
	maxBytes int64
	seq      atomic.Uint64
	mu       sync.Mutex // guards writes and trimming
}

// OpenSpool creates the spool directory if needed.
func OpenSpool(dir string, maxBytes int64) (*Spool, error) {
	if err := os.MkdirAll(filepath.Join(dir, "rejected"), 0o750); err != nil {
		return nil, err
	}
	return &Spool{dir: dir, maxBytes: maxBytes}, nil
}

// Write gzips the batch and stores it durably. It returns the number of old
// batches dropped to stay under the size limit.
func (s *Spool) Write(b Batch) (dropped int, err error) {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if err := json.NewEncoder(zw).Encode(b); err != nil {
		return 0, err
	}
	if err := zw.Close(); err != nil {
		return 0, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	name := fmt.Sprintf("%020d-%06d%s", time.Now().UnixNano(), s.seq.Add(1)%1e6, spoolExt)
	final := filepath.Join(s.dir, name)
	tmp := final + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600) // #nosec G304 -- name is generated above
	if err != nil {
		return 0, err
	}
	if _, err := f.Write(buf.Bytes()); err != nil {
		_ = f.Close()
		return 0, err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return 0, err
	}
	if err := f.Close(); err != nil {
		return 0, err
	}
	if err := os.Rename(tmp, final); err != nil {
		return 0, err
	}
	return s.trim()
}

// trim deletes the oldest batches until the spool fits in maxBytes.
func (s *Spool) trim() (int, error) {
	files, err := s.list()
	if err != nil {
		return 0, err
	}
	var total int64
	sizes := make([]int64, len(files))
	for i, f := range files {
		if fi, err := os.Stat(f); err == nil {
			sizes[i] = fi.Size()
			total += sizes[i]
		}
	}
	dropped := 0
	for i := 0; total > s.maxBytes && i < len(files)-1; i++ { // never drop the newest
		if err := os.Remove(files[i]); err == nil {
			total -= sizes[i]
			dropped++
		}
	}
	return dropped, nil
}

// list returns spooled batch files, oldest first.
func (s *Spool) list() ([]string, error) {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), spoolExt) {
			out = append(out, filepath.Join(s.dir, e.Name()))
		}
	}
	sort.Strings(out)
	return out, nil
}

// Oldest returns the oldest batch file, or "" if the spool is empty.
func (s *Spool) Oldest() (string, error) {
	files, err := s.list()
	if err != nil || len(files) == 0 {
		return "", err
	}
	return files[0], nil
}

// Len returns the number of spooled batches.
func (s *Spool) Len() int {
	files, _ := s.list()
	return len(files)
}

// Done removes a delivered batch.
func (s *Spool) Done(path string) error { return os.Remove(path) }

// Reject moves a batch the server refused into rejected/ for inspection.
func (s *Spool) Reject(path string) error {
	return os.Rename(path, filepath.Join(s.dir, "rejected", filepath.Base(path)))
}
