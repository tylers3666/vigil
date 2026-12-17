package store

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/tylers3666/vigil/pkg/event"
)

// stores returns every Store implementation to test. PostgreSQL is included
// when VIGIL_TEST_DATABASE_URL is set (CI sets it); each test gets a fresh
// schema so tests don't see each other's data.
func stores(t *testing.T) map[string]Store {
	t.Helper()
	out := map[string]Store{"memory": NewMemory()}
	url := os.Getenv("VIGIL_TEST_DATABASE_URL")
	if url == "" {
		t.Log("VIGIL_TEST_DATABASE_URL not set; skipping PostgreSQL")
		return out
	}
	ctx := context.Background()
	schema := fmt.Sprintf("test_%d", time.Now().UnixNano())
	admin, err := pgx.Connect(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = admin.Exec(context.Background(), "DROP SCHEMA "+schema+" CASCADE")
		_ = admin.Close(context.Background())
	})
	pg, err := OpenPostgres(ctx, url+sep(url)+"search_path="+schema)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pg.Close)
	out["postgres"] = pg
	return out
}

func sep(url string) string {
	for _, c := range url {
		if c == '?' {
			return "&"
		}
	}
	return "?"
}

var base = time.Date(2026, 12, 16, 23, 0, 0, 0, time.UTC)

func ev(minutes int, mutate func(*event.Event)) event.Event {
	e := event.New(base.Add(time.Duration(minutes) * time.Minute))
	e.Received = base.Add(time.Hour)
	e.Source = event.Source{Agent: "agent-1", Type: "file", Name: "/var/log/auth.log"}
	e.Category, e.Action, e.Outcome = event.CategoryAuth, "login", event.OutcomeFailure
	e.Host = event.Host{Name: "web1", OS: "linux"}
	e.User = &event.User{Name: "root"}
	e.Network = &event.Network{SrcIP: "203.0.113.7"}
	e.Severity = 3
	e.Message = "Failed password for root"
	if mutate != nil {
		mutate(&e)
	}
	return e
}

func TestInsertDeduplicates(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			a, b := ev(1, nil), ev(2, nil)
			n, err := s.Insert(ctx, []event.Event{a, b})
			if err != nil || n != 2 {
				t.Fatalf("first insert: n=%d err=%v", n, err)
			}
			n, err = s.Insert(ctx, []event.Event{a, ev(3, nil)})
			if err != nil || n != 1 {
				t.Fatalf("second insert: n=%d err=%v, want 1 new", n, err)
			}
			res, err := s.Search(ctx, Query{})
			if err != nil || len(res.Events) != 3 {
				t.Fatalf("search: %d events, err=%v", len(res.Events), err)
			}
		})
	}
}

func TestSearchFiltersAndOrder(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			events := []event.Event{
				ev(0, nil),
				ev(10, func(e *event.Event) { e.Outcome = event.OutcomeSuccess; e.Severity = 1; e.User.Name = "Tyler" }),
				ev(20, func(e *event.Event) { e.Host.Name = "DESKTOP-LAB"; e.Network.SrcIP = "::ffff:198.51.100.9" }),
				// The next two cross midnight UTC, so they land in a different partition.
				ev(70, func(e *event.Event) {
					e.Category, e.Action, e.Severity = event.CategoryProcess, "privilege_escalation", 6
					e.Message = "user NOT in sudoers 100%"
					e.Network = nil
				}),
				ev(80, func(e *event.Event) { e.User = nil; e.Message = "no user here" }),
			}
			if _, err := s.Insert(ctx, events); err != nil {
				t.Fatal(err)
			}

			cases := []struct {
				name string
				q    Query
				want []int // indexes into events, newest first
			}{
				{"all newest first", Query{}, []int{4, 3, 2, 1, 0}},
				{"time range", Query{From: base.Add(10 * time.Minute), To: base.Add(70 * time.Minute)}, []int{2, 1}},
				{"host case-insensitive", Query{Host: "desktop-lab"}, []int{2}},
				{"user case-insensitive", Query{User: "tyler"}, []int{1}},
				{"outcome", Query{Outcome: "success"}, []int{1}},
				{"category and action", Query{Category: "process", Action: "privilege_escalation"}, []int{3}},
				{"src ip", Query{SrcIP: "203.0.113.7"}, []int{4, 1, 0}},
				{"mapped ipv6 src ip", Query{SrcIP: "198.51.100.9"}, []int{2}},
				{"min severity", Query{MinSeverity: 5}, []int{3}},
				{"text", Query{Text: "SUDOERS"}, []int{3}},
				{"text with wildcard chars is literal", Query{Text: "100%"}, []int{3}},
				{"text percent alone", Query{Text: "%"}, []int{3}},
			}
			for _, tc := range cases {
				res, err := s.Search(ctx, tc.q)
				if err != nil {
					t.Fatalf("%s: %v", tc.name, err)
				}
				if name == "memory" && (tc.name == "mapped ipv6 src ip") {
					continue // the memory store compares IP strings as stored
				}
				if len(res.Events) != len(tc.want) {
					t.Errorf("%s: got %d events, want %d", tc.name, len(res.Events), len(tc.want))
					continue
				}
				for i, idx := range tc.want {
					if res.Events[i].ID != events[idx].ID {
						t.Errorf("%s: position %d is %s, want event %d", tc.name, i, res.Events[i].Message, idx)
					}
				}
			}
		})
	}
}

func TestSearchPagination(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			var all []event.Event
			for i := 0; i < 7; i++ {
				all = append(all, ev(i, nil))
			}
			// Two events with the same timestamp must still page correctly.
			all = append(all, ev(3, nil))
			if _, err := s.Insert(ctx, all); err != nil {
				t.Fatal(err)
			}
			seen := map[string]bool{}
			q := Query{Limit: 3}
			pages := 0
			for {
				res, err := s.Search(ctx, q)
				if err != nil {
					t.Fatal(err)
				}
				pages++
				for _, e := range res.Events {
					if seen[e.ID] {
						t.Fatalf("event %s returned twice", e.ID)
					}
					seen[e.ID] = true
				}
				if res.Next == nil {
					break
				}
				c, err := ParseCursor(res.Next.String())
				if err != nil {
					t.Fatal(err)
				}
				q.Before = c
			}
			if len(seen) != 8 || pages != 3 {
				t.Fatalf("saw %d events in %d pages, want 8 in 3", len(seen), pages)
			}
		})
	}
}

func TestSearchReturnsFullEvent(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			in := ev(0, func(e *event.Event) { e.Attributes = map[string]string{"auth_method": "password"}; e.Raw = "raw line" })
			if _, err := s.Insert(ctx, []event.Event{in}); err != nil {
				t.Fatal(err)
			}
			res, err := s.Search(ctx, Query{})
			if err != nil || len(res.Events) != 1 {
				t.Fatalf("%v %v", res, err)
			}
			out := res.Events[0]
			if out.Raw != "raw line" || out.Attributes["auth_method"] != "password" || !out.Received.Equal(in.Received) || !out.Timestamp.Equal(in.Timestamp) {
				t.Fatalf("round trip lost data:\n in: %+v\nout: %+v", in, out)
			}
		})
	}
}

func TestPostgresRetentionDropsOldPartitions(t *testing.T) {
	pg, ok := stores(t)["postgres"].(*Postgres)
	if !ok {
		t.Skip("needs PostgreSQL")
	}
	ctx := context.Background()
	old := ev(0, func(e *event.Event) { e.Timestamp = base.AddDate(0, 0, -40) })
	recent := ev(0, nil)
	if _, err := pg.Insert(ctx, []event.Event{old, recent}); err != nil {
		t.Fatal(err)
	}
	dropped, err := pg.DropBefore(ctx, base.AddDate(0, 0, -30))
	if err != nil {
		t.Fatal(err)
	}
	if len(dropped) != 1 {
		t.Fatalf("dropped %v, want one partition", dropped)
	}
	res, _ := pg.Search(ctx, Query{})
	if len(res.Events) != 1 || res.Events[0].ID != recent.ID {
		t.Fatalf("after retention: %+v", res.Events)
	}
	// Inserting into a dropped day recreates its partition.
	if _, err := pg.Insert(ctx, []event.Event{ev(0, func(e *event.Event) { e.Timestamp = base.AddDate(0, 0, -40) })}); err != nil {
		t.Fatal(err)
	}
}

func TestCursorRoundTrip(t *testing.T) {
	c := Cursor{Time: base.Add(123456789), ID: "abc"}
	got, err := ParseCursor(c.String())
	if err != nil || !got.Time.Equal(c.Time) || got.ID != "abc" {
		t.Fatalf("got %+v %v", got, err)
	}
	if _, err := ParseCursor("!!!"); err == nil {
		t.Fatal("expected error")
	}
}
