package detect

import (
	"errors"
	"fmt"
	"io/fs"
	"path"
	"strings"
)

// LoadRules reads every .yml and .yaml file under fsys as a match rule,
// in path order. It reports every broken file at once, each with its path,
// and fails if two files use the same rule ID.
func LoadRules(fsys fs.FS) ([]Rule, error) {
	var rules []Rule
	var errs []error
	seen := make(map[string]string) // rule ID -> file
	err := fs.WalkDir(fsys, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !isYAML(p) {
			return nil
		}
		data, err := fs.ReadFile(fsys, p)
		if err != nil {
			return err
		}
		r, err := ParseMatchRule(data)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", p, err))
			return nil
		}
		id := r.Info().ID
		if other, dup := seen[id]; dup {
			errs = append(errs, fmt.Errorf("%s: rule id %s is already used by %s", p, id, other))
			return nil
		}
		seen[id] = p
		rules = append(rules, r)
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("load rules: %w", err)
	}
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	return rules, nil
}

func isYAML(p string) bool {
	ext := strings.ToLower(path.Ext(p))
	return ext == ".yml" || ext == ".yaml"
}
