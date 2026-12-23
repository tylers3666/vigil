package detect

import (
	"slices"
	"strings"
	"testing"

	"github.com/tylers3666/vigil/pkg/event"
)

func fullEvent() event.Event {
	e := event.New(t0)
	e.Source = event.Source{Agent: "agent-1", Type: "wineventlog", Name: "Security"}
	e.Category = event.CategoryProcess
	e.Action = "process_start"
	e.Outcome = event.OutcomeSuccess
	e.Severity = 4
	e.Host = event.Host{Name: "win-01", OS: "windows", IPs: []string{"10.0.0.5", "", "fe80::1"}}
	e.User = &event.User{Name: "alice", Domain: "CORP", ID: "S-1-5-21-1"}
	e.Process = &event.Process{PID: 4242, Name: "powershell.exe", Path: `C:\Windows\powershell.exe`,
		CommandLine: "powershell -enc AAAA", ParentPID: 100, ParentName: "cmd.exe"}
	e.Network = &event.Network{SrcIP: "203.0.113.66", SrcPort: 50403, DstIP: "10.0.0.5", DstPort: 445, Protocol: "tcp"}
	e.Message = "A new process has been created"
	e.Raw = "<Event/>"
	e.Attributes = map[string]string{"logon_type": "3"}
	return e
}

func TestFieldValues(t *testing.T) {
	e := fullEvent()
	cases := map[string][]string{
		"id":                    {e.ID},
		"category":              {"process"},
		"action":                {"process_start"},
		"outcome":               {"success"},
		"severity":              {"4"},
		"message":               {"A new process has been created"},
		"raw":                   {"<Event/>"},
		"source.agent":          {"agent-1"},
		"source.type":           {"wineventlog"},
		"source.name":           {"Security"},
		"host.name":             {"win-01"},
		"host.os":               {"windows"},
		"host.ips":              {"10.0.0.5", "fe80::1"},
		"user.name":             {"alice"},
		"user.domain":           {"CORP"},
		"user.id":               {"S-1-5-21-1"},
		"process.pid":           {"4242"},
		"process.name":          {"powershell.exe"},
		"process.path":          {`C:\Windows\powershell.exe`},
		"process.command_line":  {"powershell -enc AAAA"},
		"process.parent_pid":    {"100"},
		"process.parent_name":   {"cmd.exe"},
		"network.src_ip":        {"203.0.113.66"},
		"network.src_port":      {"50403"},
		"network.dst_ip":        {"10.0.0.5"},
		"network.dst_port":      {"445"},
		"network.protocol":      {"tcp"},
		"attributes.logon_type": {"3"},
		"attributes.missing":    nil,
	}
	for path, want := range cases {
		f, err := CompileField(path)
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		if got := f.Values(&e); !slices.Equal(got, want) {
			t.Errorf("%s = %q, want %q", path, got, want)
		}
	}
}

func TestEveryFixedPathIsTested(t *testing.T) {
	// Guards against adding a field to the table without a test above.
	if n := len(FieldPaths()); n != 27 {
		t.Fatalf("there are %d fixed fields; update TestFieldValues and this count", n)
	}
}

func TestMissingSubObjectsHaveNoValues(t *testing.T) {
	e := event.New(t0) // no user, process or network
	for _, path := range []string{"user.name", "process.pid", "process.name", "network.src_ip", "network.dst_port", "host.ips", "message"} {
		f, err := CompileField(path)
		if err != nil {
			t.Fatal(err)
		}
		if got := f.Values(&e); got != nil {
			t.Errorf("%s = %q on an empty event, want nothing", path, got)
		}
	}
	sev, _ := CompileField("severity")
	if got := sev.Values(&e); !slices.Equal(got, []string{"0"}) {
		t.Errorf("severity = %q, want [0]: zero severity is info, not missing", got)
	}
}

func TestCompileFieldRejectsBadPaths(t *testing.T) {
	cases := map[string]string{
		"usr.name":    "unknown field",
		"user":        "unknown field",
		"User.Name":   "unknown field",
		"attributes.": "needs an attribute name",
		"":            "unknown field",
	}
	for path, want := range cases {
		_, err := CompileField(path)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: want error containing %q, got %v", path, want, err)
		}
	}
}
