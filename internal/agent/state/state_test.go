package state

import (
	"path/filepath"
	"testing"
)

func TestCommitPersistsAcrossOpen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "positions.json")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := s.Get("/var/log/auth.log"); ok {
		t.Fatal("new store should be empty")
	}
	if err := s.Commit(map[string]Position{"/var/log/auth.log": {FileID: "1:2", Offset: 42}}); err != nil {
		t.Fatal(err)
	}
	s2, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	got, ok := s2.Get("/var/log/auth.log")
	if !ok || got.Offset != 42 || got.FileID != "1:2" {
		t.Fatalf("got %+v, %v", got, ok)
	}
}
