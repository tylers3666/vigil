package event

import (
	"encoding/json"
	"regexp"
	"strings"
	"testing"
	"time"
)

func validEvent() Event {
	e := New(time.Now().Add(-time.Minute))
	e.Source = Source{Agent: "agent-1", Type: "file", Name: "/var/log/auth.log"}
	e.Category = CategoryAuth
	e.Action = "login"
	e.Outcome = OutcomeFailure
	e.Severity = 3
	e.Host = Host{Name: "wsl-ubuntu", OS: "linux"}
	e.User = &User{Name: "root"}
	e.Network = &Network{SrcIP: "203.0.113.7", DstPort: 22, Protocol: "tcp"}
	return e
}

func TestValidEventPasses(t *testing.T) {
	e := validEvent()
	if err := e.Validate(); err != nil {
		t.Fatalf("expected valid event, got: %v", err)
	}
}

func TestValidateReportsEachProblem(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Event)
		want   string
	}{
		{"missing id", func(e *Event) { e.ID = "" }, "id is required"},
		{"missing timestamp", func(e *Event) { e.Timestamp = time.Time{} }, "timestamp is required"},
		{"future timestamp", func(e *Event) { e.Timestamp = time.Now().Add(time.Hour) }, "in the future"},
		{"missing agent", func(e *Event) { e.Source.Agent = "" }, "source.agent is required"},
		{"bad category", func(e *Event) { e.Category = "bogus" }, "category \"bogus\""},
		{"missing action", func(e *Event) { e.Action = "" }, "action is required"},
		{"action not snake_case", func(e *Event) { e.Action = "Login Failed" }, "must be snake_case"},
		{"bad outcome", func(e *Event) { e.Outcome = "maybe" }, "outcome \"maybe\""},
		{"severity too high", func(e *Event) { e.Severity = 11 }, "outside 0-10"},
		{"severity negative", func(e *Event) { e.Severity = -1 }, "outside 0-10"},
		{"missing host", func(e *Event) { e.Host.Name = "" }, "host.name is required"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := validEvent()
			tc.mutate(&e)
			err := e.Validate()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want error containing %q, got %v", tc.want, err)
			}
		})
	}
}

func TestValidateJoinsMultipleErrors(t *testing.T) {
	var e Event
	err := e.Validate()
	if err == nil {
		t.Fatal("empty event should be invalid")
	}
	if n := strings.Count(err.Error(), "\n") + 1; n < 5 {
		t.Fatalf("expected several joined errors, got %d: %v", n, err)
	}
}

var uuidV4 = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

func TestNewIDIsUniqueUUIDv4(t *testing.T) {
	seen := make(map[string]bool)
	for i := 0; i < 1000; i++ {
		id := NewID()
		if !uuidV4.MatchString(id) {
			t.Fatalf("not a UUIDv4: %s", id)
		}
		if seen[id] {
			t.Fatalf("duplicate id: %s", id)
		}
		seen[id] = true
	}
}

func TestJSONRoundTrip(t *testing.T) {
	in := validEvent()
	b, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	var out Event
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	if out.ID != in.ID || out.Action != in.Action || out.User.Name != "root" || !out.Timestamp.Equal(in.Timestamp) {
		t.Fatalf("round trip mismatch:\n in: %+v\nout: %+v", in, out)
	}
	if strings.Contains(string(b), `"process"`) {
		t.Fatalf("nil sub-objects should be omitted: %s", b)
	}
}
