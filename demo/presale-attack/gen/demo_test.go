package main

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/smigi97/abgard/internal/app"
	"github.com/smigi97/abgard/internal/config"
)

// The demo README states these outcomes; this test keeps them true.
func TestDemoOutcomes(t *testing.T) {
	var a, b bytes.Buffer
	generate(&a)
	generate(&b)
	if a.String() != b.String() {
		t.Fatal("generator is not deterministic")
	}
	cfg, err := config.Load("../config.json")
	if err != nil {
		t.Fatal(err)
	}
	res, err := app.Replay(context.Background(), *cfg, &a, false)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, s := range res.Subjects {
		got[s.Subject] = s.Strongest
	}
	for _, want := range []string{"ip:203.0.113.66", "ip:2001:db8:66:1::/64", "account:acct-9001"} {
		if got[want] != "block" {
			t.Errorf("%s: %q, want block", want, got[want])
		}
	}
	blocks := 0
	for subj, action := range got {
		if action == "block" {
			blocks++
		}
		switch {
		case strings.HasPrefix(subj, "account:buyer-"), strings.HasPrefix(subj, "ip:192.0.2."),
			strings.HasPrefix(subj, "account:edge-"), strings.HasPrefix(subj, "ip:100.64."):
			t.Errorf("honest or poisoning-source subject %s got %s", subj, action)
		case strings.HasPrefix(subj, "wallet:"), strings.HasPrefix(subj, "ip:198.51.100."):
			if action != "watch" {
				t.Errorf("%s got %s, want watch", subj, action)
			}
		}
	}
	if blocks != 3 || len(res.Incidents) != 1 {
		t.Errorf("blocks=%d incidents=%v", blocks, res.Incidents)
	}
}
