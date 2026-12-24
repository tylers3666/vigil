package detect

import (
	"strings"
	"testing"

	"github.com/tylers3666/vigil/pkg/event"
)

const userCreatedRule = `
id: vigil-linux-user-created
name: Local user account created
severity: 5
techniques: [T1136.001]
title: "User {user.name} created on {host.name}"
match:
  category: auth
  action: [user_create, user_add]
  outcome: success
`

func userCreated(name string) event.Event {
	e := event.New(t0)
	e.Category = event.CategoryAuth
	e.Action = "user_create"
	e.Outcome = event.OutcomeSuccess
	e.Host.Name = "web-prod-01"
	e.User = &event.User{Name: name}
	e.Message = "new user: name=" + name + ", UID=1003, home=/home/" + name + ", shell=/bin/bash"
	return e
}

func mustParse(t *testing.T, src string) *MatchRule {
	t.Helper()
	r, err := ParseMatchRule([]byte(src))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestMatchRuleRaisesAlert(t *testing.T) {
	r := mustParse(t, userCreatedRule)
	ev := userCreated("sysupdate")
	ev.Network = &event.Network{SrcIP: "203.0.113.66"}
	alerts := r.Process(ev)
	if len(alerts) != 1 {
		t.Fatalf("got %d alerts, want 1", len(alerts))
	}
	a := alerts[0]
	if a.Title != "User sysupdate created on web-prod-01" {
		t.Errorf("title = %q", a.Title)
	}
	if a.Severity != 5 || a.Host != "web-prod-01" || a.User != "sysupdate" || a.SrcIP != "203.0.113.66" {
		t.Errorf("alert fields not filled in: %+v", a)
	}
	if a.EventCount != 1 || a.EventIDs[0] != ev.ID {
		t.Errorf("evidence = %v (%d)", a.EventIDs, a.EventCount)
	}
	info := r.Info()
	if info.ID != "vigil-linux-user-created" || info.Techniques[0] != "T1136.001" {
		t.Errorf("info = %+v", info)
	}
}

func TestMatchRuleWorksInEngine(t *testing.T) {
	eng, err := New([]Rule{mustParse(t, userCreatedRule)})
	if err != nil {
		t.Fatal(err)
	}
	other := userCreated("bob")
	other.Action = "user_delete"
	alerts := eng.Process([]event.Event{other, userCreated("sysupdate")})
	if len(alerts) != 1 || alerts[0].User != "sysupdate" {
		t.Fatalf("want one valid alert for sysupdate, got %+v", alerts)
	}
}

func TestOperators(t *testing.T) {
	ev := userCreated("sysupdate")
	ev.Host.IPs = []string{"10.0.0.5", "192.168.1.20"}
	ev.Process = &event.Process{CommandLine: "powershell.exe -EncodedCommand SQBFAFgA"}
	cases := []struct {
		cond string
		want bool
	}{
		{`action: USER_CREATE`, true}, // equals ignores case
		{`action: user_delete`, false},
		{`action: {equals: user_create}`, true},
		{`action: [user_delete, user_create]`, true},
		{`action: {in: [user_delete, login]}`, false},
		{`message: {contains: "SHELL=/bin/bash"}`, true},
		{`message: {contains: zsh}`, false},
		{`process.command_line: {regex: "(?i)-enc(odedcommand)? "}`, true},
		{`process.command_line: {regex: "-enc "}`, false},
		{`host.ips: 192.168.1.20`, true}, // any value of a list field
		{`host.ips: 172.16.0.1`, false},
		{`network.src_ip: 203.0.113.66`, false}, // missing field never matches
		{`severity: 0`, true},
		{`attributes.reason: invalid_user`, false},
	}
	for _, tc := range cases {
		r := mustParse(t, "id: t\nname: t\nmatch:\n  "+tc.cond+"\n")
		if got := r.Matches(&ev); got != tc.want {
			t.Errorf("%s: matched = %v, want %v", tc.cond, got, tc.want)
		}
	}
}

func TestAllConditionsMustHold(t *testing.T) {
	r := mustParse(t, userCreatedRule)
	ev := userCreated("sysupdate")
	ev.Outcome = event.OutcomeFailure
	if r.Matches(&ev) {
		t.Fatal("rule matched although outcome differs")
	}
}

func TestTitleFallsBack(t *testing.T) {
	r := mustParse(t, "id: t\nname: Plain name\nmatch:\n  action: user_create\n")
	if got := r.Process(userCreated("x"))[0].Title; got != "Plain name" {
		t.Errorf("title without template = %q, want the rule name", got)
	}
	r = mustParse(t, "id: t\nname: t\ntitle: \"From {network.src_ip}\"\nmatch:\n  action: user_create\n")
	if got := r.Process(userCreated("x"))[0].Title; got != "From ?" {
		t.Errorf("title with missing field = %q, want %q", got, "From ?")
	}
}

func TestParseMatchRuleErrors(t *testing.T) {
	cases := []struct {
		name, src, want string
	}{
		{"missing id", "name: x\nmatch: {action: a}", "id is required"},
		{"missing name", "id: x\nmatch: {action: a}", "name is required"},
		{"bad severity", "id: x\nname: x\nseverity: 12\nmatch: {action: a}", "outside 0-10"},
		{"bad technique", "id: x\nname: x\ntechniques: [brute]\nmatch: {action: a}", "not an ATT&CK ID"},
		{"no conditions", "id: x\nname: x", "at least one condition"},
		{"unknown key", "id: x\nname: x\nseverty: 3\nmatch: {action: a}", "field severty not found"},
		{"unknown field", "id: x\nname: x\nmatch: {usr.name: a}", "unknown field"},
		{"unknown operator", "id: x\nname: x\nmatch: {action: {startswith: a}}", "unknown operator"},
		{"two operators", "id: x\nname: x\nmatch: {action: {equals: a, contains: b}}", "exactly one operator"},
		{"bad regex", "id: x\nname: x\nmatch: {action: {regex: \"(\"}}", "bad regex"},
		{"empty in", "id: x\nname: x\nmatch: {action: {in: []}}", "non-empty list"},
		{"empty value", "id: x\nname: x\nmatch: {action: \"\"}", "non-empty value"},
		{"bad title field", "id: x\nname: x\ntitle: \"{usr}\"\nmatch: {action: a}", "title: unknown field"},
		{"unclosed title", "id: x\nname: x\ntitle: \"{host.name\"\nmatch: {action: a}", "unmatched {"},
		{"bad yaml", "id: [x", "parse rule"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseMatchRule([]byte(tc.src))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want error containing %q, got %v", tc.want, err)
			}
		})
	}
}
