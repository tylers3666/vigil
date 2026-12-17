// Package state persists how far the agent has read into each source, so a
// restart resumes where it left off instead of re-sending or skipping logs.
package state

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
)

// Position is the read position in one source.
type Position struct {
	FileID string `json:"file_id"` // identifies the file so rotation can be detected
	Offset int64  `json:"offset"`
}

// Store is a small JSON-file-backed map of source key to Position.
// It is safe for concurrent use.
type Store struct {
	path string
	mu   sync.Mutex
	pos  map[string]Position
}

// Open loads the store at path, creating an empty one if it doesn't exist.
func Open(path string) (*Store, error) {
	s := &Store{path: path, pos: make(map[string]Position)}
	b, err := os.ReadFile(path) // #nosec G304 -- path is derived from the agent's state_dir
	if errors.Is(err, fs.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read state: %w", err)
	}
	if err := json.Unmarshal(b, &s.pos); err != nil {
		return nil, fmt.Errorf("decode state %s: %w", path, err)
	}
	return s, nil
}

// Get returns the saved position for key.
func (s *Store) Get(key string) (Position, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.pos[key]
	return p, ok
}

// Commit records new positions and writes the store to disk atomically.
func (s *Store) Commit(updates map[string]Position) error {
	if len(updates) == 0 {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, p := range updates {
		s.pos[k] = p
	}
	b, err := json.MarshalIndent(s.pos, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(s.path, b)
}

// writeFileAtomic writes to a temp file in the same directory and renames it
// over the target, so a crash never leaves a half-written file.
func writeFileAtomic(path string, b []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-"+filepath.Base(path)+"-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }() // no-op once renamed
	if _, err := tmp.Write(b); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
