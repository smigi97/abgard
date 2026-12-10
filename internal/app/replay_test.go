package app

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/smigi97/abgard/internal/config"
)

func replayConfig(t *testing.T) config.Config {
	t.Helper()
	cfg, err := config.Parse([]byte(baseConfig))
	if err != nil {
		t.Fatal(err)
	}
	return *cfg
}

func line(t time.Time, subjects map[string]string, fields map[string]string) string {
	body := map[string]any{"events": []any{map[string]any{"kind": "claim.rejected", "subjects": subjects, "fields": fields}}}
	b, _ := json.Marshal(map[string]any{"source": "shop", "received_at": t.Format(time.RFC3339), "body": body})
	return string(b)
}

// Replay re-scores recorded events in memory: the victim wallet is never
// enforced, the repeating attacker IP is blocked, and nothing is persisted.
func TestReplayDryRun(t *testing.T) {
	start := time.Date(2026, 12, 9, 3, 0, 0, 0, time.UTC)
	victim := "0xAbC0000000000000000000000000000000000001"
	var lines []string
	for i := 0; i < 200; i++ {
		ip := fmt.Sprintf("198.51.100.%d", i%200+1)
		if i%10 == 0 {
			ip = "203.0.113.66"
		}
		lines = append(lines, line(start.Add(time.Duration(i)*time.Second), map[string]string{"ip": ip, "wallet": victim}, map[string]string{"tx_hash": "0xdeadbeef"}))
	}
	lines = append(lines, `{"source":"shop","received_at":"2026-12-09T04:00:00Z","body":{"events":[{"kind":"evil.kind","subjects":{"ip":"1.1.1.1"}}]}}`)
	in := "# recorded 2026-12-09\n" + strings.Join(lines, "\n")

	res, err := Replay(context.Background(), replayConfig(t), strings.NewReader(in), false)
	if err != nil {
		t.Fatal(err)
	}
	if res.Lines != 201 || res.Events != 200 || len(res.Rejected) != 1 {
		t.Fatalf("counts: %+v", res)
	}
	strongest := map[string]string{}
	for _, s := range res.Subjects {
		strongest[s.Subject] = s.Strongest
	}
	if strongest["ip:203.0.113.66"] != "block" {
		t.Fatalf("attacker ip: %v", strongest)
	}
	if a := strongest["wallet:"+strings.ToLower(victim)]; a != "" && a != "watch" {
		t.Fatalf("victim wallet got %s in replay", a)
	}
	if len(res.Incidents) == 0 {
		t.Fatal("no incident in replay")
	}
	red, err := Replay(context.Background(), replayConfig(t), strings.NewReader(in), true)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range red.Subjects {
		if strings.Contains(s.Subject, "203.0.113.66") || strings.Contains(s.Subject, "0xabc") {
			t.Fatalf("redacted replay shows %s", s.Subject)
		}
	}
	// A stricter policy changes the outcome: that is what replay is for.
	strict := replayConfig(t)
	strict.Policy.Ladder[2].Score = 1e6
	res2, err := Replay(context.Background(), strict, strings.NewReader(in), false)
	if err != nil {
		t.Fatal(err)
	}
	if res2.ByAction["block"] != 0 {
		t.Fatalf("unreachable block threshold still blocked: %v", res2.ByAction)
	}
}

func TestReplayRejectsBadInput(t *testing.T) {
	for _, in := range []string{"", "not json", `{"source":"shop"}`} {
		if _, err := Replay(context.Background(), replayConfig(t), strings.NewReader(in), false); err == nil {
			t.Fatalf("accepted %q", in)
		}
	}
}
