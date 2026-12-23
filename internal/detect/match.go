package detect

import (
	"bytes"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/tylers3666/vigil/pkg/alert"
	"github.com/tylers3666/vigil/pkg/event"
)

// MatchRule raises an alert for every single event that meets all of its
// conditions. It is written in YAML:
//
//	id: vigil-linux-user-created
//	name: Local user account created
//	severity: 5
//	techniques: [T1136.001]
//	title: "User {user.name} created on {host.name}"
//	match:
//	  category: auth                  # equals (case-insensitive)
//	  action: [user_create, user_add] # any of these
//	  message: {contains: "shell=/bin/bash"}
//	  process.command_line: {regex: "-enc(odedcommand)? "}
//
// Every condition must hold. A field with several values (like host.ips)
// meets a condition when any of its values does, and a missing field never
// does. Text comparisons ignore case; regex patterns are used as written,
// so add (?i) to ignore case there.
type MatchRule struct {
	info       alert.Rule
	severity   int
	title      template
	conditions []condition
}

// matchRuleYAML is the file format.
type matchRuleYAML struct {
	ID         string               `yaml:"id"`
	Name       string               `yaml:"name"`
	Severity   int                  `yaml:"severity"`
	Techniques []string             `yaml:"techniques"`
	Title      string               `yaml:"title"`
	Match      map[string]yaml.Node `yaml:"match"`
}

var techniqueID = regexp.MustCompile(`^T\d{4}(\.\d{3})?$`)

// ParseMatchRule reads one rule from YAML and checks it: required fields,
// field paths, operators, regexes and title placeholders. Unknown keys are
// errors, so a misspelled option can't be silently ignored.
func ParseMatchRule(data []byte) (*MatchRule, error) {
	var y matchRuleYAML
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&y); err != nil {
		return nil, fmt.Errorf("parse rule: %w", err)
	}

	var errs []error
	add := func(format string, args ...any) { errs = append(errs, fmt.Errorf(format, args...)) }
	if y.ID == "" {
		add("id is required")
	}
	if y.Name == "" {
		add("name is required")
	}
	if y.Severity < 0 || y.Severity > 10 {
		add("severity %d is outside 0-10", y.Severity)
	}
	for _, t := range y.Techniques {
		if !techniqueID.MatchString(t) {
			add("technique %q is not an ATT&CK ID like T1110 or T1110.001", t)
		}
	}
	if y.Title == "" {
		y.Title = y.Name
	}
	title, err := parseTemplate(y.Title)
	if err != nil {
		add("title: %v", err)
	}
	if len(y.Match) == 0 {
		add("match needs at least one condition")
	}
	r := &MatchRule{
		info:     alert.Rule{ID: y.ID, Name: y.Name, Techniques: y.Techniques},
		severity: y.Severity,
		title:    title,
	}
	for path, node := range y.Match {
		c, err := parseCondition(path, node)
		if err != nil {
			add("match %s: %v", path, err)
			continue
		}
		r.conditions = append(r.conditions, c)
	}
	if err := errors.Join(errs...); err != nil {
		if y.ID != "" {
			return nil, fmt.Errorf("rule %s: %w", y.ID, err)
		}
		return nil, err
	}
	return r, nil
}

// Info implements Rule.
func (r *MatchRule) Info() alert.Rule { return r.info }

// Process implements Rule.
func (r *MatchRule) Process(e event.Event) []alert.Alert {
	if !r.Matches(&e) {
		return nil
	}
	var a alert.Alert
	a.Title = r.title.render(&e)
	a.Severity = r.severity
	a.Host = e.Host.Name
	if e.User != nil {
		a.User = e.User.Name
	}
	if e.Network != nil {
		a.SrcIP = e.Network.SrcIP
	}
	a.AddEvidence(e)
	return []alert.Alert{a}
}

// Matches reports whether e meets every condition.
func (r *MatchRule) Matches(e *event.Event) bool {
	for _, c := range r.conditions {
		if !c.matches(e) {
			return false
		}
	}
	return true
}

// condition tests one field with one operator.
type condition struct {
	field Field
	test  func(string) bool
}

func (c condition) matches(e *event.Event) bool {
	for _, v := range c.field.Values(e) {
		if c.test(v) {
			return true
		}
	}
	return false
}

// parseCondition reads one entry of a rule's match block. The value is a
// string (equals), a list (equals any) or a one-key map naming an operator.
func parseCondition(path string, n yaml.Node) (condition, error) {
	f, err := CompileField(path)
	if err != nil {
		return condition{}, err
	}
	c := condition{field: f}
	switch n.Kind {
	case yaml.ScalarNode:
		c.test, err = operator("equals", n)
	case yaml.SequenceNode:
		c.test, err = operator("in", n)
	case yaml.MappingNode:
		if len(n.Content) != 2 {
			return condition{}, errors.New("use exactly one operator: equals, in, contains or regex")
		}
		c.test, err = operator(n.Content[0].Value, *n.Content[1])
	default:
		err = errors.New("value must be a string, a list or an operator")
	}
	return c, err
}

// operator builds the test for one operator and its argument.
func operator(op string, arg yaml.Node) (func(string) bool, error) {
	switch op {
	case "equals":
		want, err := scalar(arg)
		if err != nil {
			return nil, err
		}
		return func(v string) bool { return strings.EqualFold(v, want) }, nil
	case "contains":
		want, err := scalar(arg)
		if err != nil {
			return nil, err
		}
		want = strings.ToLower(want)
		return func(v string) bool { return strings.Contains(strings.ToLower(v), want) }, nil
	case "in":
		if arg.Kind != yaml.SequenceNode || len(arg.Content) == 0 {
			return nil, errors.New("in needs a non-empty list")
		}
		set := make(map[string]bool, len(arg.Content))
		for _, item := range arg.Content {
			s, err := scalar(*item)
			if err != nil {
				return nil, err
			}
			set[strings.ToLower(s)] = true
		}
		return func(v string) bool { return set[strings.ToLower(v)] }, nil
	case "regex":
		pattern, err := scalar(arg)
		if err != nil {
			return nil, err
		}
		re, err := regexp.Compile(pattern)
		if err != nil {
			return nil, fmt.Errorf("bad regex: %w", err)
		}
		return re.MatchString, nil
	default:
		return nil, fmt.Errorf("unknown operator %q (use equals, in, contains or regex)", op)
	}
}

func scalar(n yaml.Node) (string, error) {
	if n.Kind != yaml.ScalarNode || n.Value == "" {
		return "", errors.New("needs a non-empty value")
	}
	return n.Value, nil
}

// template is an alert title with {field.path} placeholders.
type template struct {
	parts []string // literal text, between placeholders
	refs  []Field  // refs[i] goes after parts[i]
}

func parseTemplate(s string) (template, error) {
	var t template
	for {
		start := strings.IndexByte(s, '{')
		if start < 0 {
			if strings.IndexByte(s, '}') >= 0 {
				return t, errors.New("unmatched }")
			}
			t.parts = append(t.parts, s)
			return t, nil
		}
		end := strings.IndexByte(s[start:], '}')
		if end < 0 {
			return t, errors.New("unmatched {")
		}
		f, err := CompileField(s[start+1 : start+end])
		if err != nil {
			return t, err
		}
		t.parts = append(t.parts, s[:start])
		t.refs = append(t.refs, f)
		s = s[start+end+1:]
	}
}

// render fills in the placeholders with each field's first value, or "?"
// when the event doesn't have it.
func (t template) render(e *event.Event) string {
	var b strings.Builder
	for i, p := range t.parts {
		b.WriteString(p)
		if i < len(t.refs) {
			v := "?"
			if vals := t.refs[i].Values(e); len(vals) > 0 {
				v = vals[0]
			}
			b.WriteString(v)
		}
	}
	return b.String()
}
