package detect

import (
	"strings"
	"testing"
	"testing/fstest"
)

func rulesFS(files map[string]string) fstest.MapFS {
	m := fstest.MapFS{}
	for name, src := range files {
		m[name] = &fstest.MapFile{Data: []byte(src)}
	}
	return m
}

func TestLoadRulesReadsYAMLFilesInOrder(t *testing.T) {
	fsys := rulesFS(map[string]string{
		"linux/b.yml":  "id: b\nname: B\nmatch: {action: login}\n",
		"linux/a.yaml": "id: a\nname: A\nmatch: {action: login}\n",
		"README.md":    "not a rule",
		"notes.txt":    "id: [broken",
	})
	rules, err := LoadRules(fsys)
	if err != nil {
		t.Fatal(err)
	}
	if len(rules) != 2 || rules[0].Info().ID != "a" || rules[1].Info().ID != "b" {
		t.Fatalf("want rules a then b, got %d rules", len(rules))
	}
}

func TestLoadRulesReportsEveryBadFile(t *testing.T) {
	fsys := rulesFS(map[string]string{
		"one.yml":   "id: one\nmatch: {action: login}\n",
		"two.yml":   "id: two\nname: Two\nmatch: {usr.name: x}\n",
		"three.yml": "id: three\nname: Three\nmatch: {action: login}\n",
	})
	_, err := LoadRules(fsys)
	if err == nil {
		t.Fatal("want an error")
	}
	for _, want := range []string{"one.yml: rule one: name is required", "two.yml: rule two: match usr.name: unknown field"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error should contain %q, got:\n%v", want, err)
		}
	}
	if strings.Contains(err.Error(), "three.yml") {
		t.Errorf("good file reported as broken: %v", err)
	}
}

func TestLoadRulesRejectsDuplicateIDs(t *testing.T) {
	fsys := rulesFS(map[string]string{
		"a.yml": "id: same\nname: A\nmatch: {action: login}\n",
		"b.yml": "id: same\nname: B\nmatch: {action: logout}\n",
	})
	_, err := LoadRules(fsys)
	if err == nil || !strings.Contains(err.Error(), "b.yml: rule id same is already used by a.yml") {
		t.Fatalf("want duplicate id error, got %v", err)
	}
}
