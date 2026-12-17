package store

import (
	"context"
	"sort"
	"strings"
	"sync"

	"github.com/tylers3666/vigil/pkg/event"
)

// Memory is an in-memory Store for tests and quick demos. Data is lost on
// restart.
type Memory struct {
	mu     sync.RWMutex
	events []event.Event
	seen   map[string]bool
}

// NewMemory returns an empty Memory store.
func NewMemory() *Memory { return &Memory{seen: map[string]bool{}} }

// Insert implements Store.
func (m *Memory) Insert(_ context.Context, events []event.Event) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for _, e := range events {
		key := e.ID + "|" + e.Timestamp.UTC().String()
		if m.seen[key] {
			continue
		}
		m.seen[key] = true
		m.events = append(m.events, e)
		n++
	}
	return n, nil
}

// Search implements Store.
func (m *Memory) Search(_ context.Context, q Query) (Result, error) {
	q.Normalize()
	m.mu.RLock()
	var found []event.Event
	for _, e := range m.events {
		if match(q, e) {
			found = append(found, e)
		}
	}
	m.mu.RUnlock()

	sort.Slice(found, func(i, j int) bool {
		if found[i].Timestamp.Equal(found[j].Timestamp) {
			return found[i].ID > found[j].ID
		}
		return found[i].Timestamp.After(found[j].Timestamp)
	})
	var res Result
	if len(found) > q.Limit {
		last := found[q.Limit-1]
		res.Next = &Cursor{Time: last.Timestamp, ID: last.ID}
		found = found[:q.Limit]
	}
	res.Events = found
	return res, nil
}

func match(q Query, e event.Event) bool {
	switch {
	case !q.From.IsZero() && e.Timestamp.Before(q.From),
		!q.To.IsZero() && !e.Timestamp.Before(q.To),
		!q.Before.before(e),
		q.Agent != "" && e.Source.Agent != q.Agent,
		q.Host != "" && !strings.EqualFold(e.Host.Name, q.Host),
		q.User != "" && (e.User == nil || !strings.EqualFold(e.User.Name, q.User)),
		q.Category != "" && string(e.Category) != q.Category,
		q.Action != "" && e.Action != q.Action,
		q.Outcome != "" && string(e.Outcome) != q.Outcome,
		q.SrcIP != "" && (e.Network == nil || e.Network.SrcIP != q.SrcIP),
		e.Severity < q.MinSeverity,
		q.Text != "" && !strings.Contains(strings.ToLower(e.Message), strings.ToLower(q.Text)):
		return false
	}
	return true
}

// Ping implements Store.
func (m *Memory) Ping(context.Context) error { return nil }

// Close implements Store.
func (m *Memory) Close() {}
