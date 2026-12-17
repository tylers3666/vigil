package config

import (
	"strings"
	"testing"
	"time"
)

func TestParseAppliesDefaults(t *testing.T) {
	c, err := Parse([]byte(`
hostname: lab-1
state_dir: /tmp/vigil
output:
  url: http://localhost:8080/v1/events
inputs:
  - type: file
    paths: [/var/log/auth.log]
    parser: auth
`))
	if err != nil {
		t.Fatal(err)
	}
	if c.AgentID != "lab-1" {
		t.Errorf("agent_id default = %q, want hostname", c.AgentID)
	}
	if c.Output.Type != "http" || c.Output.BatchSize != 500 || c.Output.FlushInterval != 5*time.Second {
		t.Errorf("output defaults not applied: %+v", c.Output)
	}
	if in := c.Inputs[0]; in.StartAt != "end" || in.PollInterval != time.Second {
		t.Errorf("input defaults not applied: %+v", in)
	}
}

func TestParseRejectsBadConfig(t *testing.T) {
	_, err := Parse([]byte(`
output:
  type: kafka
inputs:
  - type: socket
    start_at: middle
  - type: file
    parser: json
`))
	if err == nil {
		t.Fatal("expected error")
	}
	for _, want := range []string{"state_dir is required", "output.type", "inputs[0].type", "inputs[0].start_at", "inputs[1].paths", "inputs[1].parser"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error missing %q:\n%v", want, err)
		}
	}
}

func TestParseRejectsUnknownFields(t *testing.T) {
	_, err := Parse([]byte("state_dir: /tmp\nstate_dri: typo\n"))
	if err == nil || !strings.Contains(err.Error(), "state_dri") {
		t.Fatalf("expected unknown field error, got %v", err)
	}
}

func TestParseWinEventLog(t *testing.T) {
	c, err := Parse([]byte(`
state_dir: C:\\ProgramData\\vigil
output: {type: stdout}
inputs:
  - type: wineventlog
    channels: [Security, Microsoft-Windows-Sysmon/Operational]
`))
	if err != nil {
		t.Fatal(err)
	}
	if got := c.Inputs[0].Channels; len(got) != 2 || c.Inputs[0].Parser != "" {
		t.Fatalf("input = %+v", c.Inputs[0])
	}
	if _, err := Parse([]byte("state_dir: x\noutput: {type: stdout}\ninputs:\n  - type: wineventlog\n")); err == nil ||
		!strings.Contains(err.Error(), "channels") {
		t.Fatalf("want channels error, got %v", err)
	}
}
