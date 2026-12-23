package detect

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/tylers3666/vigil/pkg/event"
)

// Field reads one field from an event, named by a dotted path such as
// "user.name" or "attributes.logon_type". It returns every value the field
// holds, as strings: nothing when the field is empty or missing, and more
// than one value for lists like host.ips. Rules match a field when any of
// its values matches.
//
// Paths are checked once, when a rule is loaded, by CompileField. Looking up
// a field on each event is then a plain function call.
type Field struct {
	Path string
	get  func(*event.Event) []string
}

// Values returns the field's values on e.
func (f Field) Values(e *event.Event) []string { return f.get(e) }

// fields maps each supported path to its getter. Numbers are formatted in
// base 10 and zero numbers count as missing, the same as empty strings.
var fields = map[string]func(*event.Event) []string{
	"id":       func(e *event.Event) []string { return one(e.ID) },
	"category": func(e *event.Event) []string { return one(string(e.Category)) },
	"action":   func(e *event.Event) []string { return one(e.Action) },
	"outcome":  func(e *event.Event) []string { return one(string(e.Outcome)) },
	// Severity 0 is a real value (info), so it is always present.
	"severity": func(e *event.Event) []string { return []string{strconv.Itoa(e.Severity)} },
	"message":  func(e *event.Event) []string { return one(e.Message) },
	"raw":      func(e *event.Event) []string { return one(e.Raw) },

	"source.agent": func(e *event.Event) []string { return one(e.Source.Agent) },
	"source.type":  func(e *event.Event) []string { return one(e.Source.Type) },
	"source.name":  func(e *event.Event) []string { return one(e.Source.Name) },

	"host.name": func(e *event.Event) []string { return one(e.Host.Name) },
	"host.os":   func(e *event.Event) []string { return one(e.Host.OS) },
	"host.ips":  func(e *event.Event) []string { return nonEmpty(e.Host.IPs) },

	"user.name":   userField(func(u *event.User) string { return u.Name }),
	"user.domain": userField(func(u *event.User) string { return u.Domain }),
	"user.id":     userField(func(u *event.User) string { return u.ID }),

	"process.pid":          processField(func(p *event.Process) string { return num(p.PID) }),
	"process.name":         processField(func(p *event.Process) string { return p.Name }),
	"process.path":         processField(func(p *event.Process) string { return p.Path }),
	"process.command_line": processField(func(p *event.Process) string { return p.CommandLine }),
	"process.parent_pid":   processField(func(p *event.Process) string { return num(p.ParentPID) }),
	"process.parent_name":  processField(func(p *event.Process) string { return p.ParentName }),

	"network.src_ip":   networkField(func(n *event.Network) string { return n.SrcIP }),
	"network.src_port": networkField(func(n *event.Network) string { return num(n.SrcPort) }),
	"network.dst_ip":   networkField(func(n *event.Network) string { return n.DstIP }),
	"network.dst_port": networkField(func(n *event.Network) string { return num(n.DstPort) }),
	"network.protocol": networkField(func(n *event.Network) string { return n.Protocol }),
}

const attributesPrefix = "attributes."

// CompileField checks a path and returns a Field for it. Besides the fixed
// paths, "attributes.<key>" reads one source-specific attribute.
func CompileField(path string) (Field, error) {
	if get, ok := fields[path]; ok {
		return Field{Path: path, get: get}, nil
	}
	if key, ok := strings.CutPrefix(path, attributesPrefix); ok {
		if key == "" {
			return Field{}, fmt.Errorf("field %q needs an attribute name after %q", path, attributesPrefix)
		}
		return Field{Path: path, get: func(e *event.Event) []string { return one(e.Attributes[key]) }}, nil
	}
	return Field{}, fmt.Errorf("unknown field %q (known fields: %s, %s<key>)", path, strings.Join(FieldPaths(), ", "), attributesPrefix)
}

// FieldPaths lists the fixed field paths, sorted.
func FieldPaths() []string {
	paths := make([]string, 0, len(fields))
	for p := range fields {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	return paths
}

func one(s string) []string {
	if s == "" {
		return nil
	}
	return []string{s}
}

func nonEmpty(ss []string) []string {
	var out []string
	for _, s := range ss {
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}

func num(n int) string {
	if n == 0 {
		return ""
	}
	return strconv.Itoa(n)
}

func userField(f func(*event.User) string) func(*event.Event) []string {
	return func(e *event.Event) []string {
		if e.User == nil {
			return nil
		}
		return one(f(e.User))
	}
}

func processField(f func(*event.Process) string) func(*event.Event) []string {
	return func(e *event.Event) []string {
		if e.Process == nil {
			return nil
		}
		return one(f(e.Process))
	}
}

func networkField(f func(*event.Network) string) func(*event.Event) []string {
	return func(e *event.Event) []string {
		if e.Network == nil {
			return nil
		}
		return one(f(e.Network))
	}
}
