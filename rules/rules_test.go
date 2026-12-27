package rules

import (
	"testing"
	"time"

	"github.com/tylers3666/vigil/internal/agent/parse"
	"github.com/tylers3666/vigil/internal/detect"
	"github.com/tylers3666/vigil/internal/loggen"
	"github.com/tylers3666/vigil/pkg/alert"
	"github.com/tylers3666/vigil/pkg/event"
)

func engine(t *testing.T) *detect.Engine {
	t.Helper()
	rs, err := detect.LoadRules(Builtin)
	if err != nil {
		t.Fatal(err)
	}
	if len(rs) == 0 {
		t.Fatal("no built-in rules loaded")
	}
	eng, err := detect.New(rs)
	if err != nil {
		t.Fatal(err)
	}
	return eng
}

// demoAlerts runs the demo intrusion's auth.log through the real parser and
// every built-in rule.
func demoAlerts(t *testing.T) []alert.Alert {
	t.Helper()
	p, err := parse.New("auth", parse.Context{AgentID: "t", Hostname: "fallback", SourceType: "file"})
	if err != nil {
		t.Fatal(err)
	}
	var events []event.Event
	for _, l := range loggen.New(1).Story(time.Now().Add(-time.Minute)) {
		events = append(events, p.Parse(l.Text))
	}
	return engine(t).Process(events)
}

func byRule(alerts []alert.Alert) map[string][]alert.Alert {
	m := map[string][]alert.Alert{}
	for _, a := range alerts {
		m[a.Rule.ID] = append(m[a.Rule.ID], a)
	}
	return m
}

func TestDemoBackdoorAccountIsDetected(t *testing.T) {
	got := byRule(demoAlerts(t))["vigil-user-created"]
	if len(got) != 1 {
		t.Fatalf("want 1 user-created alert from the demo, got %d", len(got))
	}
	a := got[0]
	if a.User != "sysupdate" || a.Host != loggen.Hostname || a.Title != "User sysupdate created on web-prod-01" {
		t.Fatalf("unexpected alert: %+v", a)
	}
}

func TestWindowsUserCreationIsDetected(t *testing.T) {
	// The shape the winlog mapper gives event 4720.
	e := event.New(time.Now().Add(-time.Minute))
	e.Source = event.Source{Agent: "t", Type: "wineventlog", Name: "Security"}
	e.Category, e.Action, e.Outcome, e.Severity = event.CategoryAuth, "user_create", event.OutcomeSuccess, 4
	e.Host.Name = "win-01"
	e.User = &event.User{Name: "helpdesk2", Domain: "CORP"}
	got := byRule(engine(t).Process([]event.Event{e}))["vigil-user-created"]
	if len(got) != 1 || got[0].Title != "User helpdesk2 created on win-01" {
		t.Fatalf("want one alert for helpdesk2, got %+v", got)
	}
}
