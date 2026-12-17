package loggen

import (
	"testing"
	"time"

	"github.com/tylers3666/vigil/internal/agent/parse"
	"github.com/tylers3666/vigil/pkg/event"
)

// TestStoryParses checks every generated line goes through the real auth
// parser and that the attack is visible in the resulting events.
func TestStoryParses(t *testing.T) {
	end := time.Now().Add(-time.Minute)
	lines := New(1).Story(end)
	p, err := parse.New("auth", parse.Context{AgentID: "t", Hostname: "fallback", SourceType: "file"})
	if err != nil {
		t.Fatal(err)
	}

	counts := map[string]int{}
	var prev time.Time
	for _, l := range lines {
		e := p.Parse(l.Text)
		if err := e.Validate(); err != nil {
			t.Fatalf("invalid event for %q: %v", l.Text, err)
		}
		if e.Host.Name != Hostname || !e.Timestamp.Equal(l.Time.Truncate(time.Microsecond)) {
			t.Fatalf("header not parsed for %q: host=%s ts=%v want %v", l.Text, e.Host.Name, e.Timestamp, l.Time)
		}
		if l.Time.Before(prev) {
			t.Fatalf("lines out of order at %q", l.Text)
		}
		prev = l.Time
		if e.Category == event.CategoryOther || (e.Category == event.CategorySystem && e.Action == "log") {
			t.Fatalf("line not recognised by the auth parser: %q", l.Text)
		}
		key := string(e.Category) + "/" + e.Action + "/" + string(e.Outcome)
		if e.Network != nil && e.Network.SrcIP == AttackerIP {
			key = "attacker:" + key
		}
		counts[key]++
	}
	if !prev.Before(end) {
		t.Fatalf("story should end before %v, last line at %v", end, prev)
	}

	want := map[string]int{
		"attacker:auth/login/failure":          40,
		"attacker:auth/login/success":          1,
		"auth/user_create/success":             1,
		"auth/login/failure":                   6, // scanner noise
		"process/privilege_escalation/success": 3 + 5,
	}
	for k, n := range want {
		if counts[k] != n {
			t.Errorf("%s: got %d, want %d (all counts: %v)", k, counts[k], n, counts)
		}
	}
}

func TestDeterministic(t *testing.T) {
	end := time.Date(2026, 12, 17, 5, 0, 0, 0, time.UTC)
	a, b := New(7).Story(end), New(7).Story(end)
	if len(a) != len(b) {
		t.Fatal("same seed should give the same story")
	}
	for i := range a {
		if a[i] != b[i] {
			t.Fatalf("line %d differs", i)
		}
	}
}
