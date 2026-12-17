package main

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/tylers3666/vigil/internal/ingest/api"
	"github.com/tylers3666/vigil/internal/ingest/store"
	"github.com/tylers3666/vigil/pkg/event"
)

func TestSearchAgainstRealAPI(t *testing.T) {
	st := store.NewMemory()
	var events []event.Event
	for i := 0; i < 12; i++ {
		e := event.New(time.Now().Add(-time.Duration(i) * time.Minute))
		e.Source = event.Source{Agent: "a1", Type: "file"}
		e.Category, e.Action, e.Outcome, e.Severity = event.CategoryAuth, "login", event.OutcomeFailure, 3
		e.Host = event.Host{Name: "web1"}
		e.User = &event.User{Name: "root"}
		e.Network = &event.Network{SrcIP: "203.0.113.7"}
		e.Message = "Failed password for root"
		events = append(events, e)
	}
	if _, err := st.Insert(context.Background(), events); err != nil {
		t.Fatal(err)
	}
	srv := &api.Server{Store: st, APIKeys: []string{"test-key-123456789"}, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	env := func(k string) string {
		return map[string]string{"VIGIL_SERVER": ts.URL, "VIGIL_API_KEY": "test-key-123456789"}[k]
	}

	var out bytes.Buffer
	// limit 10 with 12 matches exercises paging inside the CLI.
	if err := run([]string{"search", "-outcome", "failure", "-limit", "10"}, &out, env); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "auth/login") || !strings.Contains(out.String(), "10 events") {
		t.Fatalf("unexpected output:\n%s", out.String())
	}

	out.Reset()
	if err := run([]string{"search", "-json", "-limit", "3"}, &out, env); err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(out.String(), "\n"); n != 3 {
		t.Fatalf("want 3 JSON lines, got %d", n)
	}

	badEnv := func(k string) string {
		return map[string]string{"VIGIL_SERVER": ts.URL, "VIGIL_API_KEY": "wrong"}[k]
	}
	if err := run([]string{"search"}, &out, badEnv); err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("want 401 error, got %v", err)
	}
}

func TestUsage(t *testing.T) {
	if err := run(nil, io.Discard, func(string) string { return "" }); err == nil {
		t.Fatal("expected usage error")
	}
	if err := run([]string{"bogus"}, io.Discard, func(string) string { return "" }); err == nil {
		t.Fatal("expected unknown command error")
	}
}
