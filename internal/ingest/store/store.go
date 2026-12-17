// Package store defines how the ingest service saves and searches events,
// with a PostgreSQL implementation for real use and an in-memory one for
// tests.
package store

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/tylers3666/vigil/pkg/event"
)

// Store saves and searches events.
type Store interface {
	// Insert stores events, skipping any whose (id, timestamp) is already
	// stored. It returns how many were newly stored.
	Insert(ctx context.Context, events []event.Event) (inserted int, err error)
	// Search returns matching events, newest first.
	Search(ctx context.Context, q Query) (Result, error)
	// Ping checks the store is reachable.
	Ping(ctx context.Context) error
	Close()
}

// Query filters events. Zero values mean "don't filter on this".
type Query struct {
	From, To    time.Time
	Agent       string
	Host        string
	User        string
	Category    string
	Action      string
	Outcome     string
	SrcIP       string
	MinSeverity int
	Text        string // case-insensitive substring of the message
	Limit       int
	Before      *Cursor // continue after the last event of a previous page
}

// Cursor marks a position in newest-first order.
type Cursor struct {
	Time time.Time
	ID   string
}

// Result is one page of search results.
type Result struct {
	Events []event.Event
	Next   *Cursor // nil when there are no more results
}

// MaxLimit caps how many events one search returns.
const MaxLimit = 1000

// Normalize applies defaults and bounds.
func (q *Query) Normalize() {
	if q.Limit <= 0 {
		q.Limit = 100
	}
	if q.Limit > MaxLimit {
		q.Limit = MaxLimit
	}
}

// String encodes the cursor for use in a URL.
func (c Cursor) String() string {
	return base64.RawURLEncoding.EncodeToString([]byte(c.Time.UTC().Format(time.RFC3339Nano) + "|" + c.ID))
}

// ParseCursor decodes a cursor made by Cursor.String.
func ParseCursor(s string) (*Cursor, error) {
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return nil, errors.New("bad cursor")
	}
	ts, id, ok := strings.Cut(string(b), "|")
	if !ok {
		return nil, errors.New("bad cursor")
	}
	t, err := time.Parse(time.RFC3339Nano, ts)
	if err != nil {
		return nil, fmt.Errorf("bad cursor time: %w", err)
	}
	return &Cursor{Time: t, ID: id}, nil
}

// before reports whether e comes after cursor c in newest-first order.
func (c *Cursor) before(e event.Event) bool {
	if c == nil {
		return true
	}
	if e.Timestamp.Equal(c.Time) {
		return e.ID < c.ID
	}
	return e.Timestamp.Before(c.Time)
}
