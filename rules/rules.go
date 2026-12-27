// Package rules holds the detection rules that ship with Vigil, one YAML
// file per rule, grouped in folders by event category. They are built into
// the binaries, so the engine has rules to run without any setup.
package rules

import "embed"

// Builtin is every shipped rule file.
//
//go:embed */*.yml
var Builtin embed.FS
