package parse

import (
	"regexp"
	"strconv"
	"strings"

	"github.com/tylers3666/vigil/pkg/event"
)

// authParser understands Linux authentication logs (/var/log/auth.log on
// Debian and Ubuntu, /var/log/secure on RHEL): sshd, sudo, PAM and account
// management messages.
type authParser struct{ syslog syslogParser }

var (
	sshFailedRe   = regexp.MustCompile(`^Failed (\S+) for (invalid user )?(\S*) from (\S+) port (\d+)`)
	sshAcceptedRe = regexp.MustCompile(`^Accepted (\S+) for (\S+) from (\S+) port (\d+)`)
	sshInvalidRe  = regexp.MustCompile(`^Invalid user (\S*) from (\S+)(?: port (\d+))?`)
	sessionRe     = regexp.MustCompile(`^pam_unix\(([\w-]+):session\): session (opened|closed) for user ([^\s(]+)`)
	pamFailRe     = regexp.MustCompile(`^pam_unix\(([\w-]+):auth\): authentication failure;.*?(?:\buser=(\S+))?$`)
	sudoRe        = regexp.MustCompile(`^\s*(\S+) : (.*)$`)
	newUserRe     = regexp.MustCompile(`^new user: name=([^,]+),`)
	delUserRe     = regexp.MustCompile(`^delete user '([^']+)'`)
)

func (p authParser) Parse(line string) event.Event {
	e, h := p.syslog.parse(line)
	if h == nil {
		return e
	}
	msg := h.Message

	switch h.Program {
	case "sshd":
		p.sshd(&e, msg)
	case "sudo":
		p.sudo(&e, msg)
	case "useradd", "userdel":
		p.account(&e, msg)
	}
	// PAM lines can come from many programs (sshd, sudo, su, login, ...).
	if strings.HasPrefix(msg, "pam_unix(") {
		p.pam(&e, msg)
	}
	return e
}

func (p authParser) sshd(e *event.Event, msg string) {
	switch {
	case sshFailedRe.MatchString(msg):
		m := sshFailedRe.FindStringSubmatch(msg)
		setAuth(e, "login", event.OutcomeFailure, 3)
		e.User = &event.User{Name: m[3]}
		e.Network = sshNet(m[4], m[5])
		e.Attributes = map[string]string{"auth_method": m[1]}
		if m[2] != "" {
			e.Attributes["reason"] = "invalid_user"
			e.Severity = 4
		}
	case sshAcceptedRe.MatchString(msg):
		m := sshAcceptedRe.FindStringSubmatch(msg)
		setAuth(e, "login", event.OutcomeSuccess, 1)
		e.User = &event.User{Name: m[2]}
		e.Network = sshNet(m[3], m[4])
		e.Attributes = map[string]string{"auth_method": m[1]}
	case sshInvalidRe.MatchString(msg):
		m := sshInvalidRe.FindStringSubmatch(msg)
		setAuth(e, "login", event.OutcomeFailure, 4)
		e.User = &event.User{Name: m[1]}
		e.Network = sshNet(m[2], m[3])
		e.Attributes = map[string]string{"reason": "invalid_user"}
	}
}

// sudo lines look like:
//
//	tyler : TTY=pts/0 ; PWD=/home/tyler ; USER=root ; COMMAND=/usr/bin/apt update
//	tyler : user NOT in sudoers ; TTY=pts/0 ; PWD=/home/tyler ; USER=root ; COMMAND=/bin/bash
//	tyler : 3 incorrect password attempts ; TTY=pts/0 ; ...
func (p authParser) sudo(e *event.Event, msg string) {
	m := sudoRe.FindStringSubmatch(msg)
	if m == nil {
		return
	}
	fields := map[string]string{}
	var problem string
	for _, part := range strings.Split(m[2], " ; ") {
		if k, v, ok := strings.Cut(part, "="); ok && k == strings.ToUpper(k) {
			fields[k] = v
		} else {
			problem = strings.TrimSpace(part)
		}
	}
	if fields["COMMAND"] == "" {
		return
	}
	e.Category = event.CategoryProcess
	e.Action = "privilege_escalation"
	e.User = &event.User{Name: m[1]}
	e.Process = &event.Process{Name: "sudo", PID: e.Process.PID, CommandLine: fields["COMMAND"]}
	e.Attributes = map[string]string{"target_user": fields["USER"], "tty": fields["TTY"], "cwd": fields["PWD"]}
	if problem == "" {
		e.Outcome = event.OutcomeSuccess
		e.Severity = 2
		return
	}
	e.Outcome = event.OutcomeFailure
	e.Attributes["reason"] = problem
	e.Severity = 4
	if strings.Contains(problem, "NOT in sudoers") {
		e.Severity = 6
	}
}

func (p authParser) pam(e *event.Event, msg string) {
	if m := sessionRe.FindStringSubmatch(msg); m != nil {
		action := "session_start"
		if m[2] == "closed" {
			action = "session_end"
		}
		setAuth(e, action, event.OutcomeSuccess, 0)
		e.User = &event.User{Name: m[3]}
		e.Attributes = map[string]string{"service": m[1]}
		return
	}
	if m := pamFailRe.FindStringSubmatch(msg); m != nil {
		setAuth(e, "login", event.OutcomeFailure, 3)
		if m[2] != "" {
			e.User = &event.User{Name: m[2]}
		}
		e.Attributes = map[string]string{"service": m[1]}
	}
}

func (p authParser) account(e *event.Event, msg string) {
	if m := newUserRe.FindStringSubmatch(msg); m != nil {
		e.Category, e.Action, e.Outcome, e.Severity = event.CategoryAuth, "user_create", event.OutcomeSuccess, 4
		e.User = &event.User{Name: m[1]}
	} else if m := delUserRe.FindStringSubmatch(msg); m != nil {
		e.Category, e.Action, e.Outcome, e.Severity = event.CategoryAuth, "user_delete", event.OutcomeSuccess, 4
		e.User = &event.User{Name: m[1]}
	}
}

func setAuth(e *event.Event, action string, outcome event.Outcome, sev int) {
	e.Category = event.CategoryAuth
	e.Action = action
	e.Outcome = outcome
	e.Severity = sev
}

func sshNet(ip, port string) *event.Network {
	p, _ := strconv.Atoi(port)
	return &event.Network{SrcIP: ip, SrcPort: p, Protocol: "tcp"}
}
