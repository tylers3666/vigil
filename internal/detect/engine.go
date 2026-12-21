// Package detect is the detection engine. It runs rules over events as they
// arrive and turns their matches into alerts.
package detect

import (
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/tylers3666/vigil/pkg/alert"
	"github.com/tylers3666/vigil/pkg/event"
)

// Rule looks at events one at a time and reports what it detects.
//
// Process is called once per event, in the order the engine receives them.
// A rule that needs to remember earlier events (a threshold or a sequence)
// keeps that state itself. The alerts it returns only need the detection
// details: title, severity, entities and evidence. The engine fills in the
// rule, ID, creation time and status.
type Rule interface {
	Info() alert.Rule
	Process(e event.Event) []alert.Alert
}

// Engine runs a fixed set of rules.
type Engine struct {
	rules []Rule
	now   func() time.Time
	log   *slog.Logger
}

// Option configures an Engine.
type Option func(*Engine)

// WithClock sets the clock used to stamp alerts. Tests use it to get
// predictable output.
func WithClock(now func() time.Time) Option { return func(e *Engine) { e.now = now } }

// WithLogger sets where rule failures are logged.
func WithLogger(l *slog.Logger) Option { return func(e *Engine) { e.log = l } }

// New returns an engine for the given rules. Every rule needs an ID and a
// name, and no two rules may share an ID, because alerts are tied back to
// their rule by ID.
func New(rules []Rule, opts ...Option) (*Engine, error) {
	e := &Engine{now: time.Now, log: slog.Default()}
	for _, o := range opts {
		o(e)
	}
	var errs []error
	seen := make(map[string]bool)
	for i, r := range rules {
		info := r.Info()
		switch {
		case info.ID == "":
			errs = append(errs, fmt.Errorf("rule %d has no id", i))
		case info.Name == "":
			errs = append(errs, fmt.Errorf("rule %s has no name", info.ID))
		case seen[info.ID]:
			errs = append(errs, fmt.Errorf("rule id %s is used more than once", info.ID))
		}
		seen[info.ID] = true
	}
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	e.rules = rules
	return e, nil
}

// Rules returns the rules the engine runs.
func (e *Engine) Rules() []Rule { return e.rules }

// Process runs every rule over the events, in order, and returns the alerts
// they raise. A rule that panics or returns an invalid alert is logged and
// skipped for that event, so one broken rule can't stop the others.
func (e *Engine) Process(events []event.Event) []alert.Alert {
	var out []alert.Alert
	for _, ev := range events {
		for _, r := range e.rules {
			for _, a := range e.run(r, ev) {
				e.stamp(&a, r.Info())
				if err := a.Validate(); err != nil {
					e.log.Error("rule raised an invalid alert", "rule", a.Rule.ID, "event", ev.ID, "err", err)
					continue
				}
				out = append(out, a)
			}
		}
	}
	return out
}

// run calls one rule on one event, turning a panic into a logged error.
func (e *Engine) run(r Rule, ev event.Event) (alerts []alert.Alert) {
	defer func() {
		if p := recover(); p != nil {
			e.log.Error("rule panicked", "rule", r.Info().ID, "event", ev.ID, "panic", p)
			alerts = nil
		}
	}()
	return r.Process(ev)
}

// stamp fills in the fields the engine owns.
func (e *Engine) stamp(a *alert.Alert, info alert.Rule) {
	a.SchemaVersion = alert.SchemaVersion
	if a.ID == "" {
		a.ID = event.NewID()
	}
	a.Created = e.now().UTC()
	a.Rule = info
	if a.Status == "" {
		a.Status = alert.StatusOpen
	}
}
