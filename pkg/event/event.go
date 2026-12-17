// Package event defines the common event format shared by every component of
// the platform. Collectors convert raw logs (syslog, auth.log, Windows Event
// Log, Sysmon, ...) into Events; the ingest service stores them; the detection
// engine reads them.
//
// The format is intentionally small. It borrows ideas from OCSF and ECS
// (a category, an action and an outcome, plus typed sub-objects) without
// trying to implement either standard in full.
package event

import (
	"crypto/rand"
	"errors"
	"fmt"
	"strings"
	"time"
)

// SchemaVersion is bumped whenever a breaking change is made to Event.
const SchemaVersion = "0.1"

// Category groups events by what they describe.
type Category string

// Event categories.
const (
	CategoryAuth    Category = "auth"
	CategoryProcess Category = "process"
	CategoryNetwork Category = "network"
	CategoryFile    Category = "file"
	CategorySystem  Category = "system"
	CategoryOther   Category = "other"
)

var validCategories = map[Category]bool{
	CategoryAuth: true, CategoryProcess: true, CategoryNetwork: true,
	CategoryFile: true, CategorySystem: true, CategoryOther: true,
}

// Outcome says whether the action succeeded.
type Outcome string

// Event outcomes.
const (
	OutcomeSuccess Outcome = "success"
	OutcomeFailure Outcome = "failure"
	OutcomeUnknown Outcome = "unknown"
)

// Event is one normalized log record.
type Event struct {
	SchemaVersion string    `json:"schema_version"`
	ID            string    `json:"id"`
	Timestamp     time.Time `json:"timestamp"`          // when it happened on the source
	Received      time.Time `json:"received,omitempty"` // set by the ingest service

	Source   Source   `json:"source"`
	Category Category `json:"category"`
	Action   string   `json:"action"` // snake_case verb, e.g. "login", "process_start"
	Outcome  Outcome  `json:"outcome,omitempty"`
	Severity int      `json:"severity"` // 0 (info) to 10 (critical)

	Host    Host     `json:"host"`
	User    *User    `json:"user,omitempty"`
	Process *Process `json:"process,omitempty"`
	Network *Network `json:"network,omitempty"`

	Message    string            `json:"message,omitempty"`
	Raw        string            `json:"raw,omitempty"`
	Attributes map[string]string `json:"attributes,omitempty"`
}

// Source identifies the collector and input that produced the event.
type Source struct {
	Agent string `json:"agent"`          // agent ID
	Type  string `json:"type"`           // e.g. "file", "syslog", "wineventlog"
	Name  string `json:"name,omitempty"` // e.g. "/var/log/auth.log", "Security"
}

// Host is the machine the event happened on.
type Host struct {
	Name string   `json:"name"`
	OS   string   `json:"os,omitempty"`
	IPs  []string `json:"ips,omitempty"`
}

// User is the account involved in the event.
type User struct {
	Name   string `json:"name,omitempty"`
	Domain string `json:"domain,omitempty"`
	ID     string `json:"id,omitempty"`
}

// Process describes a running program.
type Process struct {
	PID         int    `json:"pid,omitempty"`
	Name        string `json:"name,omitempty"`
	Path        string `json:"path,omitempty"`
	CommandLine string `json:"command_line,omitempty"`
	ParentPID   int    `json:"parent_pid,omitempty"`
	ParentName  string `json:"parent_name,omitempty"`
}

// Network describes a connection.
type Network struct {
	SrcIP    string `json:"src_ip,omitempty"`
	SrcPort  int    `json:"src_port,omitempty"`
	DstIP    string `json:"dst_ip,omitempty"`
	DstPort  int    `json:"dst_port,omitempty"`
	Protocol string `json:"protocol,omitempty"`
}

// New returns an Event with the schema version, a fresh ID and the given
// timestamp filled in.
func New(ts time.Time) Event {
	return Event{SchemaVersion: SchemaVersion, ID: NewID(), Timestamp: ts.UTC(), Outcome: OutcomeUnknown}
}

// NewID returns a random RFC 4122 version 4 UUID.
func NewID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(fmt.Sprintf("event: crypto/rand failed: %v", err))
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// maxClockSkew is how far in the future a timestamp may be before it is
// rejected as bogus.
const maxClockSkew = 5 * time.Minute

// Validate reports every problem with the event, joined into one error.
func (e *Event) Validate() error {
	var errs []error
	add := func(format string, args ...any) { errs = append(errs, fmt.Errorf(format, args...)) }

	if e.SchemaVersion == "" {
		add("schema_version is required")
	}
	if e.ID == "" {
		add("id is required")
	}
	if e.Timestamp.IsZero() {
		add("timestamp is required")
	} else if e.Timestamp.After(time.Now().Add(maxClockSkew)) {
		add("timestamp %s is in the future", e.Timestamp.Format(time.RFC3339))
	}
	if e.Source.Agent == "" {
		add("source.agent is required")
	}
	if e.Source.Type == "" {
		add("source.type is required")
	}
	if !validCategories[e.Category] {
		add("category %q is not one of auth, process, network, file, system, other", e.Category)
	}
	if e.Action == "" {
		add("action is required")
	} else if e.Action != strings.ToLower(e.Action) || strings.ContainsAny(e.Action, " -") {
		add("action %q must be snake_case", e.Action)
	}
	switch e.Outcome {
	case "", OutcomeSuccess, OutcomeFailure, OutcomeUnknown:
	default:
		add("outcome %q is not one of success, failure, unknown", e.Outcome)
	}
	if e.Severity < 0 || e.Severity > 10 {
		add("severity %d is outside 0-10", e.Severity)
	}
	if e.Host.Name == "" {
		add("host.name is required")
	}
	return errors.Join(errs...)
}
