// Package parse turns raw log lines into common events.
package parse

import (
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Header holds the fields at the start of a syslog line.
type Header struct {
	Time    time.Time
	Host    string
	Program string
	PID     int
	Message string
}

var (
	// Classic BSD format used by rsyslog's default template:
	//   Dec 17 02:15:04 host sshd[812]: message
	bsdRe = regexp.MustCompile(`^([A-Z][a-z]{2} [ \d]\d \d{2}:\d{2}:\d{2}) (\S+) ([^\s\[:]+)(?:\[(\d+)\])?: ?(.*)$`)
	// High-precision format used by newer Ubuntu and Debian:
	//   2026-12-17T02:15:04.123456+00:00 host sshd[812]: message
	isoRe = regexp.MustCompile(`^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})) (\S+) ([^\s\[:]+)(?:\[(\d+)\])?: ?(.*)$`)
)

// SplitHeader splits a syslog line into its header and message. now is used
// to fill in the year, which the BSD format leaves out; loc is the timezone
// the log was written in.
func SplitHeader(line string, now time.Time, loc *time.Location) (Header, bool) {
	if m := isoRe.FindStringSubmatch(line); m != nil {
		ts, err := time.Parse(time.RFC3339Nano, normalizeOffset(m[1]))
		if err != nil {
			return Header{}, false
		}
		return header(ts, m), true
	}
	if m := bsdRe.FindStringSubmatch(line); m != nil {
		ts, err := time.ParseInLocation("Jan _2 15:04:05 2006", m[1]+" "+strconv.Itoa(now.Year()), loc)
		if err != nil {
			return Header{}, false
		}
		// A December line read in early January belongs to last year.
		if ts.After(now.Add(24 * time.Hour)) {
			ts = ts.AddDate(-1, 0, 0)
		}
		return header(ts, m), true
	}
	return Header{}, false
}

func header(ts time.Time, m []string) Header {
	pid, _ := strconv.Atoi(m[4])
	return Header{Time: ts.UTC(), Host: m[2], Program: m[3], PID: pid, Message: strings.TrimSpace(m[5])}
}

// normalizeOffset turns "+0000" into "+00:00" so RFC 3339 parsing accepts it.
func normalizeOffset(s string) string {
	if n := len(s); n > 5 && (s[n-5] == '+' || s[n-5] == '-') && !strings.Contains(s[n-5:], ":") {
		return s[:n-2] + ":" + s[n-2:]
	}
	return s
}
