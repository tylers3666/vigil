package alert

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/tylers3666/vigil/pkg/event"
)

var t0 = time.Date(2026, 12, 17, 4, 36, 0, 0, time.UTC)

func failedLogin(at time.Time) event.Event {
	e := event.New(at)
	e.Category = event.CategoryAuth
	e.Action = "login"
	e.Outcome = event.OutcomeFailure
	return e
}

func validAlert() Alert {
	a := New(Rule{ID: "vigil-ssh-brute-force", Name: "SSH brute force", Techniques: []string{"T1110.001"}}, t0.Add(time.Minute))
	a.Title = "SSH brute force from 203.0.113.66"
	a.Severity = 6
	a.Host = "web-prod-01"
	a.SrcIP = "203.0.113.66"
	a.AddEvidence(failedLogin(t0))
	return a
}

func TestValidAlertPasses(t *testing.T) {
	a := validAlert()
	if err := a.Validate(); err != nil {
		t.Fatalf("expected valid alert, got: %v", err)
	}
	if a.Status != StatusOpen {
		t.Fatalf("new alert should be open, got %q", a.Status)
	}
}

func TestValidateReportsEachProblem(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Alert)
		want   string
	}{
		{"missing id", func(a *Alert) { a.ID = "" }, "id is required"},
		{"missing created", func(a *Alert) { a.Created = time.Time{} }, "created is required"},
		{"missing rule id", func(a *Alert) { a.Rule.ID = "" }, "rule.id is required"},
		{"missing rule name", func(a *Alert) { a.Rule.Name = "" }, "rule.name is required"},
		{"bad technique", func(a *Alert) { a.Rule.Techniques = []string{"brute force"} }, "not an ATT&CK ID"},
		{"missing title", func(a *Alert) { a.Title = "" }, "title is required"},
		{"severity too high", func(a *Alert) { a.Severity = 11 }, "outside 0-10"},
		{"bad status", func(a *Alert) { a.Status = "snoozed" }, "status \"snoozed\""},
		{"missing span", func(a *Alert) { a.FirstSeen = time.Time{} }, "first_seen and last_seen are required"},
		{"span backwards", func(a *Alert) { a.LastSeen = a.FirstSeen.Add(-time.Second) }, "last_seen is before first_seen"},
		{"no evidence", func(a *Alert) { a.EventIDs = nil }, "at least one event id"},
		{"count too low", func(a *Alert) { a.EventCount = 0 }, "event_count 0 is less than"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a := validAlert()
			tc.mutate(&a)
			err := a.Validate()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want error containing %q, got %v", tc.want, err)
			}
		})
	}
}

func TestAddEvidenceTracksSpanAndCount(t *testing.T) {
	a := New(Rule{ID: "r", Name: "r"}, t0)
	// Events can arrive out of order.
	for _, offset := range []int{30, 0, 60, 10} {
		a.AddEvidence(failedLogin(t0.Add(time.Duration(offset) * time.Second)))
	}
	if !a.FirstSeen.Equal(t0) || !a.LastSeen.Equal(t0.Add(time.Minute)) {
		t.Fatalf("span = %s to %s, want %s to %s", a.FirstSeen, a.LastSeen, t0, t0.Add(time.Minute))
	}
	if a.EventCount != 4 || len(a.EventIDs) != 4 {
		t.Fatalf("count = %d, ids = %d, want 4 and 4", a.EventCount, len(a.EventIDs))
	}
}

func TestAddEvidenceCapsEventIDs(t *testing.T) {
	a := New(Rule{ID: "r", Name: "r"}, t0)
	for i := 0; i < MaxEvidence+50; i++ {
		a.AddEvidence(failedLogin(t0.Add(time.Duration(i) * time.Second)))
	}
	if len(a.EventIDs) != MaxEvidence {
		t.Fatalf("kept %d ids, want %d", len(a.EventIDs), MaxEvidence)
	}
	if a.EventCount != MaxEvidence+50 {
		t.Fatalf("count = %d, want %d", a.EventCount, MaxEvidence+50)
	}
}

func TestJSONRoundTrip(t *testing.T) {
	in := validAlert()
	b, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	var out Alert
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	if out.ID != in.ID || out.Rule.ID != in.Rule.ID || out.SrcIP != in.SrcIP ||
		!out.FirstSeen.Equal(in.FirstSeen) || out.EventIDs[0] != in.EventIDs[0] {
		t.Fatalf("round trip mismatch:\n in: %+v\nout: %+v", in, out)
	}
	if strings.Contains(string(b), `"user"`) {
		t.Fatalf("empty user should be omitted: %s", b)
	}
}
