package parse

import (
	"fmt"
	"time"

	"github.com/tylers3666/vigil/pkg/event"
)

// Context is what a parser needs to know about where a line came from.
type Context struct {
	AgentID    string
	Hostname   string
	OS         string
	SourceType string // e.g. "file"
	SourceName string // e.g. "/var/log/auth.log"
	Location   *time.Location
	Now        func() time.Time
}

// Parser turns one raw line into an event. It always returns an event: a
// line it doesn't recognise still becomes a generic event with the raw text,
// so nothing is silently dropped.
type Parser interface {
	Parse(line string) event.Event
}

// New returns the parser with the given name ("auth", "syslog" or "raw").
func New(name string, ctx Context) (Parser, error) {
	if ctx.Location == nil {
		ctx.Location = time.Local
	}
	if ctx.Now == nil {
		ctx.Now = time.Now
	}
	switch name {
	case "raw":
		return rawParser{ctx}, nil
	case "syslog":
		return syslogParser{ctx}, nil
	case "auth":
		return authParser{syslogParser{ctx}}, nil
	default:
		return nil, fmt.Errorf("unknown parser %q", name)
	}
}

// base builds an event with the fields every parser fills the same way.
func (c Context) base(line string, ts time.Time) event.Event {
	e := event.New(ts)
	e.Source = event.Source{Agent: c.AgentID, Type: c.SourceType, Name: c.SourceName}
	e.Host = event.Host{Name: c.Hostname, OS: c.OS}
	e.Category = event.CategoryOther
	e.Action = "log"
	e.Message = line
	e.Raw = line
	return e
}

// rawParser keeps the line as is, timestamped when it was read.
type rawParser struct{ ctx Context }

func (p rawParser) Parse(line string) event.Event {
	return p.ctx.base(line, p.ctx.Now())
}

// syslogParser understands the syslog header but not the message.
type syslogParser struct{ ctx Context }

func (p syslogParser) Parse(line string) event.Event {
	e, _ := p.parse(line)
	return e
}

func (p syslogParser) parse(line string) (event.Event, *Header) {
	now := p.ctx.Now()
	h, ok := SplitHeader(line, now, p.ctx.Location)
	if !ok {
		return p.ctx.base(line, now), nil
	}
	e := p.ctx.base(line, h.Time)
	e.Category = event.CategorySystem
	e.Message = h.Message
	if h.Host != "" {
		e.Host.Name = h.Host
	}
	if h.Program != "" {
		e.Process = &event.Process{Name: h.Program, PID: h.PID}
	}
	return e, &h
}
