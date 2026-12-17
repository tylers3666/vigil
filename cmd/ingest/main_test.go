package main

import (
	"strings"
	"testing"
)

func env(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func TestLoadConfig(t *testing.T) {
	c, err := loadConfig(env(map[string]string{
		"INGEST_API_KEYS": " key-aaaaaaaaaaaaaaaa , key-bbbbbbbbbbbbbbbb ,",
		"RETENTION_DAYS":  "7",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if c.Addr != ":8080" || len(c.APIKeys) != 2 || c.RetentionDays != 7 {
		t.Fatalf("got %+v", c)
	}
}

func TestLoadConfigErrors(t *testing.T) {
	cases := map[string]map[string]string{
		"INGEST_API_KEYS": {},
		"at least 16":     {"INGEST_API_KEYS": "short"},
		"RETENTION_DAYS":  {"INGEST_ALLOW_NO_AUTH": "true", "RETENTION_DAYS": "-1"},
		"TLS_CERT_FILE":   {"INGEST_ALLOW_NO_AUTH": "true", "TLS_CERT_FILE": "cert.pem"},
	}
	for want, vars := range cases {
		if _, err := loadConfig(env(vars)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("want error containing %q, got %v", want, err)
		}
	}
	if _, err := loadConfig(env(map[string]string{"INGEST_ALLOW_NO_AUTH": "true"})); err != nil {
		t.Errorf("no-auth mode should be allowed explicitly: %v", err)
	}
}
