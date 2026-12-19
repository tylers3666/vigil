// Package alert defines the alert format raised by the detection engine.
//
// An Alert says that a rule matched: which rule, when the activity started
// and stopped, which host, user and IP were involved, and which events were
// the evidence. Alerts point to events by ID rather than copying them, so an
// analyst (or the investigation UI) can pull the full events from storage.
package alert

import (
	"errors"
	"fmt"
	"regexp"
	"time"

	"github.com/tylers3666/vigil/pkg/event"
)

// SchemaVersion is bumped whenever a breaking change is made to Alert.
const SchemaVersion = "0.1"

// Status is where an alert is in triage.
type Status string

// Alert statuses.
const (
	StatusOpen         Status = "open"
	StatusAcknowledged Status = "acknowledged"
	StatusClosed       Status = "closed"
)

// MaxEvidence caps how many event IDs one alert keeps. A brute-force alert
// can match thousands of events; the first ones are enough to investigate
// from, and EventCount still says how many there were.
const MaxEvidence = 100

// Alert is one detection raised by a rule.
type Alert struct {
	SchemaVersion string    `json:"schema_version"`
	ID            string    `json:"id"`
	Created       time.Time `json:"created"` // when the engine raised it

	Rule     Rule   `json:"rule"`
	Title    string `json:"title"`    // e.g. "SSH brute force from 203.0.113.66"
	Severity int    `json:"severity"` // 0 (info) to 10 (critical), same scale as events
	Status   Status `json:"status"`

	// FirstSeen and LastSeen span the matching events' timestamps.
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`

	// The entities involved, so alerts can be filtered and pivoted on.
	Host  string `json:"host,omitempty"`
	User  string `json:"user,omitempty"`
	SrcIP string `json:"src_ip,omitempty"`

	EventIDs   []string `json:"event_ids"`   // evidence, at most MaxEvidence
	EventCount int      `json:"event_count"` // total matching events
}

// Rule identifies the rule that raised the alert.
type Rule struct {
	ID   string `json:"id"`   // stable, e.g. "vigil-ssh-brute-force" or a Sigma UUID
	Name string `json:"name"` // human-readable
	// Techniques are MITRE ATT&CK technique IDs, e.g. "T1110.001".
	Techniques []string `json:"techniques,omitempty"`
}

// New returns an open Alert with the schema version, a fresh ID and the
// creation time filled in.
func New(r Rule, created time.Time) Alert {
	return Alert{
		SchemaVersion: SchemaVersion,
		ID:            event.NewID(),
		Created:       created.UTC(),
		Rule:          r,
		Status:        StatusOpen,
	}
}

// AddEvidence records a matching event: it widens the FirstSeen/LastSeen
// span, counts the event and keeps its ID while there is room.
func (a *Alert) AddEvidence(e event.Event) {
	if a.FirstSeen.IsZero() || e.Timestamp.Before(a.FirstSeen) {
		a.FirstSeen = e.Timestamp
	}
	if e.Timestamp.After(a.LastSeen) {
		a.LastSeen = e.Timestamp
	}
	a.EventCount++
	if len(a.EventIDs) < MaxEvidence {
		a.EventIDs = append(a.EventIDs, e.ID)
	}
}

var techniqueID = regexp.MustCompile(`^T\d{4}(\.\d{3})?$`)

// Validate reports every problem with the alert, joined into one error.
func (a *Alert) Validate() error {
	var errs []error
	add := func(format string, args ...any) { errs = append(errs, fmt.Errorf(format, args...)) }

	if a.SchemaVersion == "" {
		add("schema_version is required")
	}
	if a.ID == "" {
		add("id is required")
	}
	if a.Created.IsZero() {
		add("created is required")
	}
	if a.Rule.ID == "" {
		add("rule.id is required")
	}
	if a.Rule.Name == "" {
		add("rule.name is required")
	}
	for _, t := range a.Rule.Techniques {
		if !techniqueID.MatchString(t) {
			add("rule technique %q is not an ATT&CK ID like T1110 or T1110.001", t)
		}
	}
	if a.Title == "" {
		add("title is required")
	}
	if a.Severity < 0 || a.Severity > 10 {
		add("severity %d is outside 0-10", a.Severity)
	}
	switch a.Status {
	case StatusOpen, StatusAcknowledged, StatusClosed:
	default:
		add("status %q is not one of open, acknowledged, closed", a.Status)
	}
	if a.FirstSeen.IsZero() || a.LastSeen.IsZero() {
		add("first_seen and last_seen are required")
	} else if a.LastSeen.Before(a.FirstSeen) {
		add("last_seen is before first_seen")
	}
	if len(a.EventIDs) == 0 {
		add("at least one event id is required")
	}
	if len(a.EventIDs) > MaxEvidence {
		add("%d event ids is more than the limit of %d", len(a.EventIDs), MaxEvidence)
	}
	if a.EventCount < len(a.EventIDs) {
		add("event_count %d is less than the %d event ids listed", a.EventCount, len(a.EventIDs))
	}
	return errors.Join(errs...)
}
