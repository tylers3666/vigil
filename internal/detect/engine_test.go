package detect

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/tylers3666/vigil/pkg/alert"
	"github.com/tylers3666/vigil/pkg/event"
)

var t0 = time.Date(2026, 12, 17, 4, 36, 0, 0, time.UTC)

// testRule raises an alert for every event its match function accepts.
type testRule struct {
	info  alert.Rule
	match func(event.Event) bool
	seen  []string // IDs of every event it was given
}

func (r *testRule) Info() alert.Rule { return r.info }

func (r *testRule) Process(e event.Event) []alert.Alert {
	r.seen = append(r.seen, e.ID)
	if !r.match(e) {
		return nil
	}
	var a alert.Alert
	a.Title = r.info.Name + " on " + e.Host.Name
	a.Severity = 5
	a.Host = e.Host.Name
	a.AddEvidence(e)
	return []alert.Alert{a}
}

func rule(id string, match func(event.Event) bool) *testRule {
	return &testRule{info: alert.Rule{ID: id, Name: "Rule " + id}, match: match}
}

func login(outcome event.Outcome, at time.Time) event.Event {
	e := event.New(at)
	e.Category = event.CategoryAuth
	e.Action = "login"
	e.Outcome = outcome
	e.Host.Name = "web-prod-01"
	return e
}

func failed(e event.Event) bool { return e.Outcome == event.OutcomeFailure }

func quietLogger(buf *bytes.Buffer) *slog.Logger {
	return slog.New(slog.NewTextHandler(buf, nil))
}

func TestNewRejectsBadRuleSets(t *testing.T) {
	cases := []struct {
		name  string
		rules []Rule
		want  string
	}{
		{"missing id", []Rule{rule("", failed)}, "rule 0 has no id"},
		{"missing name", []Rule{&testRule{info: alert.Rule{ID: "x"}}}, "rule x has no name"},
		{"duplicate id", []Rule{rule("a", failed), rule("a", failed)}, "rule id a is used more than once"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := New(tc.rules)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want error containing %q, got %v", tc.want, err)
			}
		})
	}
}

func TestProcessRaisesStampedAlerts(t *testing.T) {
	created := t0.Add(time.Hour)
	r := rule("failed-login", failed)
	eng, err := New([]Rule{r}, WithClock(func() time.Time { return created }))
	if err != nil {
		t.Fatal(err)
	}
	events := []event.Event{
		login(event.OutcomeSuccess, t0),
		login(event.OutcomeFailure, t0.Add(time.Second)),
	}
	alerts := eng.Process(events)
	if len(alerts) != 1 {
		t.Fatalf("got %d alerts, want 1", len(alerts))
	}
	a := alerts[0]
	if a.Rule.ID != "failed-login" || a.Rule.Name != "Rule failed-login" {
		t.Fatalf("rule not filled in: %+v", a.Rule)
	}
	if a.ID == "" || a.SchemaVersion != alert.SchemaVersion || a.Status != alert.StatusOpen {
		t.Fatalf("engine fields not filled in: %+v", a)
	}
	if !a.Created.Equal(created) {
		t.Fatalf("created = %s, want %s", a.Created, created)
	}
	if a.EventIDs[0] != events[1].ID {
		t.Fatalf("evidence = %v, want the failed login %s", a.EventIDs, events[1].ID)
	}
}

func TestProcessGivesEveryRuleEveryEventInOrder(t *testing.T) {
	a, b := rule("a", failed), rule("b", failed)
	eng, err := New([]Rule{a, b})
	if err != nil {
		t.Fatal(err)
	}
	var events []event.Event
	for i := range 5 {
		events = append(events, login(event.OutcomeFailure, t0.Add(time.Duration(i)*time.Second)))
	}
	if got := len(eng.Process(events)); got != 10 {
		t.Fatalf("got %d alerts, want 10 (5 events x 2 rules)", got)
	}
	for _, r := range []*testRule{a, b} {
		if len(r.seen) != len(events) {
			t.Fatalf("rule %s saw %d events, want %d", r.info.ID, len(r.seen), len(events))
		}
		for i, id := range r.seen {
			if id != events[i].ID {
				t.Fatalf("rule %s saw events out of order at %d", r.info.ID, i)
			}
		}
	}
}

func TestPanickingRuleDoesNotStopOthers(t *testing.T) {
	var logs bytes.Buffer
	broken := rule("broken", func(event.Event) bool { panic("boom") })
	ok := rule("ok", failed)
	eng, err := New([]Rule{broken, ok}, WithLogger(quietLogger(&logs)))
	if err != nil {
		t.Fatal(err)
	}
	alerts := eng.Process([]event.Event{login(event.OutcomeFailure, t0)})
	if len(alerts) != 1 || alerts[0].Rule.ID != "ok" {
		t.Fatalf("want one alert from the working rule, got %+v", alerts)
	}
	if !strings.Contains(logs.String(), "rule panicked") || !strings.Contains(logs.String(), "broken") {
		t.Fatalf("panic not logged: %s", logs.String())
	}
}

func TestInvalidAlertIsDropped(t *testing.T) {
	var logs bytes.Buffer
	// No evidence and no title, so the alert fails validation.
	bad := &badRule{}
	eng, err := New([]Rule{bad}, WithLogger(quietLogger(&logs)))
	if err != nil {
		t.Fatal(err)
	}
	if alerts := eng.Process([]event.Event{login(event.OutcomeFailure, t0)}); len(alerts) != 0 {
		t.Fatalf("invalid alert should be dropped, got %+v", alerts)
	}
	if !strings.Contains(logs.String(), "invalid alert") {
		t.Fatalf("invalid alert not logged: %s", logs.String())
	}
}

type badRule struct{}

func (badRule) Info() alert.Rule                  { return alert.Rule{ID: "bad", Name: "Bad"} }
func (badRule) Process(event.Event) []alert.Alert { return []alert.Alert{{}} }
