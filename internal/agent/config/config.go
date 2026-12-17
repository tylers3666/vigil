// Package config loads and validates the agent's YAML configuration.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"net/url"
	"os"
	"time"

	"gopkg.in/yaml.v3"
)

// Config is the top-level agent configuration.
type Config struct {
	AgentID  string  `yaml:"agent_id"`
	Hostname string  `yaml:"hostname"`  // defaults to os.Hostname()
	StateDir string  `yaml:"state_dir"` // positions and spooled batches live here
	Output   Output  `yaml:"output"`
	Inputs   []Input `yaml:"inputs"`
}

// Output says where events are sent.
type Output struct {
	Type          string        `yaml:"type"` // "http" or "stdout"
	URL           string        `yaml:"url"`
	APIKey        string        `yaml:"api_key"`
	BatchSize     int           `yaml:"batch_size"`
	FlushInterval time.Duration `yaml:"flush_interval"`
	Timeout       time.Duration `yaml:"timeout"`
	MaxSpoolBytes int64         `yaml:"max_spool_bytes"`
}

// Input is one log source.
type Input struct {
	Type         string        `yaml:"type"`     // "file" or "wineventlog"
	Paths        []string      `yaml:"paths"`    // file inputs
	Channels     []string      `yaml:"channels"` // wineventlog inputs, e.g. Security
	Parser       string        `yaml:"parser"`   // file inputs: "auth", "syslog" or "raw"
	StartAt      string        `yaml:"start_at"` // "end" (default) or "beginning"
	PollInterval time.Duration `yaml:"poll_interval"`
}

// Load reads, defaults and validates the config file at path.
func Load(path string) (*Config, error) {
	b, err := os.ReadFile(path) // #nosec G304 -- path comes from the operator's command line
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	return Parse(b)
}

// Parse decodes YAML, applies defaults and validates the result.
func Parse(b []byte) (*Config, error) {
	var c Config
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	if err := c.applyDefaults(); err != nil {
		return nil, err
	}
	if err := c.Validate(); err != nil {
		return nil, fmt.Errorf("invalid config:\n%w", err)
	}
	return &c, nil
}

func (c *Config) applyDefaults() error {
	if c.Hostname == "" {
		h, err := os.Hostname()
		if err != nil {
			return fmt.Errorf("hostname not set and os.Hostname failed: %w", err)
		}
		c.Hostname = h
	}
	if c.AgentID == "" {
		c.AgentID = c.Hostname
	}
	if c.Output.Type == "" {
		c.Output.Type = "http"
	}
	if c.Output.BatchSize == 0 {
		c.Output.BatchSize = 500
	}
	if c.Output.FlushInterval == 0 {
		c.Output.FlushInterval = 5 * time.Second
	}
	if c.Output.Timeout == 0 {
		c.Output.Timeout = 15 * time.Second
	}
	if c.Output.MaxSpoolBytes == 0 {
		c.Output.MaxSpoolBytes = 256 << 20 // 256 MiB
	}
	for i := range c.Inputs {
		in := &c.Inputs[i]
		if in.Parser == "" && in.Type == "file" {
			in.Parser = "raw"
		}
		if in.StartAt == "" {
			in.StartAt = "end"
		}
		if in.PollInterval == 0 {
			in.PollInterval = time.Second
		}
	}
	return nil
}

// Validate reports every problem in the config.
func (c *Config) Validate() error {
	var errs []error
	add := func(format string, args ...any) { errs = append(errs, fmt.Errorf(format, args...)) }

	if c.StateDir == "" {
		add("state_dir is required")
	}
	switch c.Output.Type {
	case "stdout":
	case "http":
		u, err := url.Parse(c.Output.URL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			add("output.url must be an http(s) URL, got %q", c.Output.URL)
		}
	default:
		add("output.type %q must be http or stdout", c.Output.Type)
	}
	if c.Output.BatchSize < 1 || c.Output.BatchSize > 10000 {
		add("output.batch_size %d must be between 1 and 10000", c.Output.BatchSize)
	}
	if len(c.Inputs) == 0 {
		add("at least one input is required")
	}
	for i, in := range c.Inputs {
		switch in.Type {
		case "file":
			if len(in.Paths) == 0 {
				add("inputs[%d].paths must list at least one file", i)
			}
			switch in.Parser {
			case "auth", "syslog", "raw":
			default:
				add("inputs[%d].parser %q must be auth, syslog or raw", i, in.Parser)
			}
		case "wineventlog":
			if len(in.Channels) == 0 {
				add("inputs[%d].channels must list at least one channel", i)
			}
			if in.Parser != "" {
				add("inputs[%d].parser is not used by wineventlog inputs", i)
			}
		default:
			add("inputs[%d].type %q must be file or wineventlog", i, in.Type)
		}
		if in.StartAt != "end" && in.StartAt != "beginning" {
			add("inputs[%d].start_at %q must be end or beginning", i, in.StartAt)
		}
	}
	return errors.Join(errs...)
}
