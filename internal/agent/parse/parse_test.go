package parse

import (
	"testing"
	"time"

	"github.com/tylers3666/vigil/pkg/event"
)

var testNow = time.Date(2026, 12, 17, 3, 0, 0, 0, time.UTC)

func testCtx() Context {
	return Context{
		AgentID: "agent-1", Hostname: "fallback-host", OS: "linux",
		SourceType: "file", SourceName: "/var/log/auth.log",
		Location: time.UTC, Now: func() time.Time { return testNow },
	}
}

func mustParser(t *testing.T, name string) Parser {
	t.Helper()
	p, err := New(name, testCtx())
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestSplitHeaderFormats(t *testing.T) {
	cases := []struct {
		line string
		want time.Time
		prog string
		pid  int
	}{
		{"Dec 17 02:15:04 web1 sshd[812]: hello", time.Date(2026, 12, 17, 2, 15, 4, 0, time.UTC), "sshd", 812},
		{"Dec  7 02:15:04 web1 CRON[5]: x", time.Date(2026, 12, 7, 2, 15, 4, 0, time.UTC), "CRON", 5},
		{"Dec 17 02:15:04 web1 kernel: x", time.Date(2026, 12, 17, 2, 15, 4, 0, time.UTC), "kernel", 0},
		{"2026-12-17T02:15:04.123456+00:00 web1 sshd[812]: hi", time.Date(2026, 12, 17, 2, 15, 4, 123456000, time.UTC), "sshd", 812},
		{"2026-12-16T19:15:04-0700 web1 sudo: hi", time.Date(2026, 12, 17, 2, 15, 4, 0, time.UTC), "sudo", 0},
	}
	for _, tc := range cases {
		h, ok := SplitHeader(tc.line, testNow, time.UTC)
		if !ok {
			t.Errorf("failed to parse %q", tc.line)
			continue
		}
		if !h.Time.Equal(tc.want) || h.Program != tc.prog || h.PID != tc.pid || h.Host != "web1" {
			t.Errorf("%q: got %+v", tc.line, h)
		}
	}
}

func TestSplitHeaderYearRollover(t *testing.T) {
	jan := time.Date(2027, 1, 1, 0, 5, 0, 0, time.UTC)
	h, ok := SplitHeader("Dec 31 23:59:59 h p: x", jan, time.UTC)
	if !ok || h.Time.Year() != 2026 {
		t.Fatalf("want 2026, got %v (ok=%v)", h.Time, ok)
	}
}

func TestAuthParser(t *testing.T) {
	cases := []struct {
		name     string
		line     string
		category event.Category
		action   string
		outcome  event.Outcome
		user     string
		srcIP    string
		severity int
		attrs    map[string]string
	}{
		{
			name: "ssh failed password", category: event.CategoryAuth, action: "login", outcome: event.OutcomeFailure,
			line: "Dec 17 02:15:04 web1 sshd[812]: Failed password for root from 203.0.113.7 port 51122 ssh2",
			user: "root", srcIP: "203.0.113.7", severity: 3, attrs: map[string]string{"auth_method": "password"},
		},
		{
			name: "ssh failed password invalid user", category: event.CategoryAuth, action: "login", outcome: event.OutcomeFailure,
			line: "Dec 17 02:15:04 web1 sshd[812]: Failed password for invalid user admin from 203.0.113.7 port 51122 ssh2",
			user: "admin", srcIP: "203.0.113.7", severity: 4, attrs: map[string]string{"reason": "invalid_user"},
		},
		{
			name: "ssh invalid user", category: event.CategoryAuth, action: "login", outcome: event.OutcomeFailure,
			line: "Dec 17 02:15:04 web1 sshd[812]: Invalid user oracle from 198.51.100.4 port 40022",
			user: "oracle", srcIP: "198.51.100.4", severity: 4,
		},
		{
			name: "ssh accepted publickey", category: event.CategoryAuth, action: "login", outcome: event.OutcomeSuccess,
			line: "2026-12-17T02:15:04.000000+00:00 web1 sshd[900]: Accepted publickey for tyler from 192.0.2.10 port 50000 ssh2: ED25519 SHA256:abc",
			user: "tyler", srcIP: "192.0.2.10", severity: 1, attrs: map[string]string{"auth_method": "publickey"},
		},
		{
			name: "pam session opened", category: event.CategoryAuth, action: "session_start", outcome: event.OutcomeSuccess,
			line: "Dec 17 02:15:05 web1 sshd[900]: pam_unix(sshd:session): session opened for user tyler(uid=1000) by (uid=0)",
			user: "tyler", attrs: map[string]string{"service": "sshd"},
		},
		{
			name: "pam session closed", category: event.CategoryAuth, action: "session_end", outcome: event.OutcomeSuccess,
			line: "Dec 17 02:20:05 web1 systemd-logind[1]: pam_unix(login:session): session closed for user tyler",
			user: "tyler",
		},
		{
			name: "pam auth failure su", category: event.CategoryAuth, action: "login", outcome: event.OutcomeFailure,
			line: "Dec 17 02:15:04 web1 su[1234]: pam_unix(su:auth): authentication failure; logname=tyler uid=1000 euid=0 tty=pts/0 ruser=tyler rhost=  user=root",
			user: "root", severity: 3, attrs: map[string]string{"service": "su"},
		},
		{
			name: "sudo success", category: event.CategoryProcess, action: "privilege_escalation", outcome: event.OutcomeSuccess,
			line: "Dec 17 02:16:00 web1 sudo:    tyler : TTY=pts/0 ; PWD=/home/tyler ; USER=root ; COMMAND=/usr/bin/apt update",
			user: "tyler", severity: 2, attrs: map[string]string{"target_user": "root", "tty": "pts/0", "cwd": "/home/tyler"},
		},
		{
			name: "sudo not in sudoers", category: event.CategoryProcess, action: "privilege_escalation", outcome: event.OutcomeFailure,
			line: "Dec 17 02:16:00 web1 sudo:    guest : user NOT in sudoers ; TTY=pts/1 ; PWD=/home/guest ; USER=root ; COMMAND=/bin/bash",
			user: "guest", severity: 6, attrs: map[string]string{"reason": "user NOT in sudoers"},
		},
		{
			name: "useradd", category: event.CategoryAuth, action: "user_create", outcome: event.OutcomeSuccess,
			line: "Dec 17 02:17:00 web1 useradd[2000]: new user: name=backdoor, UID=1001, GID=1001, home=/home/backdoor, shell=/bin/bash, from=/dev/pts/0",
			user: "backdoor", severity: 4,
		},
		{
			name: "unrecognised sshd line stays generic", category: event.CategorySystem, action: "log", outcome: event.OutcomeUnknown,
			line: "Dec 17 02:15:04 web1 sshd[812]: Server listening on 0.0.0.0 port 22.",
		},
	}

	p := mustParser(t, "auth")
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := p.Parse(tc.line)
			if err := e.Validate(); err != nil {
				t.Fatalf("invalid event: %v", err)
			}
			if e.Category != tc.category || e.Action != tc.action || e.Outcome != tc.outcome || e.Severity != tc.severity {
				t.Errorf("got %s/%s/%s sev %d, want %s/%s/%s sev %d",
					e.Category, e.Action, e.Outcome, e.Severity, tc.category, tc.action, tc.outcome, tc.severity)
			}
			if tc.user != "" && (e.User == nil || e.User.Name != tc.user) {
				t.Errorf("user = %+v, want %q", e.User, tc.user)
			}
			if tc.srcIP != "" && (e.Network == nil || e.Network.SrcIP != tc.srcIP) {
				t.Errorf("network = %+v, want src %q", e.Network, tc.srcIP)
			}
			for k, v := range tc.attrs {
				if e.Attributes[k] != v {
					t.Errorf("attributes[%q] = %q, want %q", k, e.Attributes[k], v)
				}
			}
			if e.Raw != tc.line || e.Host.Name != "web1" {
				t.Errorf("raw/host not preserved: %q %q", e.Raw, e.Host.Name)
			}
		})
	}
}

func TestSudoCommandLine(t *testing.T) {
	e := mustParser(t, "auth").Parse("Dec 17 02:16:00 web1 sudo[77]:    tyler : TTY=pts/0 ; PWD=/tmp ; USER=root ; COMMAND=/usr/bin/cat /etc/shadow")
	if e.Process == nil || e.Process.CommandLine != "/usr/bin/cat /etc/shadow" || e.Process.PID != 77 {
		t.Fatalf("process = %+v", e.Process)
	}
}

func TestUnparseableLineKeepsRawText(t *testing.T) {
	for _, name := range []string{"auth", "syslog", "raw"} {
		e := mustParser(t, name).Parse("not a syslog line at all")
		if err := e.Validate(); err != nil {
			t.Fatalf("%s: invalid event: %v", name, err)
		}
		if e.Raw != "not a syslog line at all" || e.Host.Name != "fallback-host" || !e.Timestamp.Equal(testNow) {
			t.Errorf("%s: got %+v", name, e)
		}
	}
}

func TestUnknownParser(t *testing.T) {
	if _, err := New("json", testCtx()); err == nil {
		t.Fatal("expected error")
	}
}
