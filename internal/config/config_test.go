package config

import (
	"strings"
	"testing"
)

const minimal = `{
  "redis": {"addr": "redis:6379"},
  "pepper": {"env": "P"},
  "subject_kinds": {"ip": {"type": "ip"}, "account": {}},
  "event_kinds": {"x": {"weight": 1}},
  "sources": [{"name": "app", "key_id": "app-1", "secret": {"env": "S"}, "attests": ["ip"], "rate_per_sec": 10, "burst": 10}],
  "policy": {"half_life": "30m", "ladder": [{"action": "watch", "score": 1, "ttl": "10m"}, {"action": "block", "score": 5, "ttl": "1h"}]}
}`

func TestMinimalValidAndSafeDefaults(t *testing.T) {
	c, err := Parse([]byte(minimal))
	if err != nil {
		t.Fatal(err)
	}
	if c.Enforcement.Enabled || c.Responders.Check.Enforce {
		t.Fatal("enforcement must be off by default")
	}
	if c.Listen.Admin != "127.0.0.1:8082" {
		t.Fatalf("admin listener default %s", c.Listen.Admin)
	}
}

// Defaults must not name kinds the deployment does not have.
func TestDefaultsOnlyUseDeclaredKinds(t *testing.T) {
	noAccount := strings.Replace(minimal, `"subject_kinds": {"ip": {"type": "ip"}, "account": {}}`, `"subject_kinds": {"ip": {"type": "ip"}, "wallet": {}}`, 1)
	c, err := Parse([]byte(noAccount))
	if err != nil {
		t.Fatalf("config without an account kind rejected: %v", err)
	}
	if len(c.AutoAllowlistKinds) != 0 || len(c.RawSubjectKinds) != 1 {
		t.Fatalf("defaults: auto=%v raw=%v", c.AutoAllowlistKinds, c.RawSubjectKinds)
	}
	// An explicit setting that names an unknown kind is still an error.
	bad := strings.Replace(noAccount, `"redis"`, `"auto_allowlist_kinds": ["account"], "redis"`, 1)
	if _, err := Parse([]byte(bad)); err == nil {
		t.Fatal("explicit unknown kind accepted")
	}
}

func TestRejects(t *testing.T) {
	cases := map[string][2]string{
		"public admin listener":    {`"redis"`, `"listen": {"admin": "0.0.0.0:8082"}, "redis"`},
		"unknown field":            {`"redis"`, `"enforcment": {"enabled": true}, "redis"`},
		"ladder starts with block": {`{"action": "watch", "score": 1, "ttl": "10m"}, `, ``},
		"ttl above ceiling":        {`"ttl": "1h"`, `"ttl": "2000h"`},
		"attests unknown kind":     {`"attests": ["ip"]`, `"attests": ["wallet"]`},
		"bad trusted proxy":        {`"redis"`, `"trusted_proxies": ["not-an-ip"], "redis"`},
		"secret inline":            {`"secret": {"env": "S"}`, `"secret": "hunter2"`},
	}
	for name, rep := range cases {
		t.Run(name, func(t *testing.T) {
			in := strings.Replace(minimal, rep[0], rep[1], 1)
			if in == minimal {
				t.Fatal("test replacement did not apply")
			}
			if _, err := Parse([]byte(in)); err == nil {
				t.Fatal("accepted")
			}
		})
	}
	ok := strings.Replace(minimal, `"redis"`, `"listen": {"admin": "0.0.0.0:8082", "allow_public_admin": true}, "redis"`, 1)
	if _, err := Parse([]byte(ok)); err != nil {
		t.Fatalf("explicit public admin rejected: %v", err)
	}
}

func TestSecretRef(t *testing.T) {
	t.Setenv("ABGARD_T", "value")
	if b, err := (SecretRef{Env: "ABGARD_T"}).Load(); err != nil || string(b) != "value" {
		t.Fatal(b, err)
	}
	_, err := (SecretRef{Env: "ABGARD_MISSING_VAR"}).Load()
	if err == nil || strings.Contains(err.Error(), "value") {
		t.Fatal(err)
	}
	if _, err := (SecretRef{Env: "A", File: "B"}).Load(); err == nil {
		t.Fatal("env and file both accepted")
	}
}
