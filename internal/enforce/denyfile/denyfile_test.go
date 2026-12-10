package denyfile

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/smigi97/abgard/internal/core"
)

func dec(raw string, kind core.SubjectKind, prov core.Provenance, a core.Action, m core.Mode, exp time.Duration) core.Decision {
	now := time.Unix(1_800_000_000, 0)
	return core.Decision{Subject: core.Subject{Kind: kind, Raw: raw, Provenance: prov}, Action: a, Mode: m, CreatedAt: now, ExpiresAt: now.Add(exp)}
}

func TestSyncWritesOnlyEnforcedProvenIPBlocks(t *testing.T) {
	dir := t.TempDir()
	e, err := New(Options{Path: filepath.Join(dir, "deny.conf"), Enforce: true, MaxEntries: 100})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0)
	in := []core.Decision{
		dec("203.0.113.7", "ip", core.Proven, core.ActionBlock, core.ModeEnforce, time.Hour),
		dec("2001:db8:1:2::/64", "ip", core.Proven, core.ActionBlock, core.ModeEnforce, time.Hour),
		dec("203.0.113.8", "ip", core.Proven, core.ActionThrottle, core.ModeEnforce, time.Hour), // not a block
		dec("203.0.113.9", "ip", core.Proven, core.ActionBlock, core.ModeDryRun, time.Hour),     // dry-run
		dec("203.0.113.10", "ip", core.Claimed, core.ActionBlock, core.ModeEnforce, time.Hour),  // claimed
		dec("203.0.113.11", "ip", core.Proven, core.ActionBlock, core.ModeEnforce, -time.Hour),  // expired
		dec("0x2222", "wallet", core.Proven, core.ActionBlock, core.ModeEnforce, time.Hour),     // not an ip
		dec("10.0.0.0/8", "ip", core.Proven, core.ActionBlock, core.ModeEnforce, time.Hour),     // too wide
		dec("1.2.3.4; include /etc/passwd", "ip", core.Proven, core.ActionBlock, core.ModeEnforce, time.Hour),
	}
	changed, n, err := e.Sync(context.Background(), in, now, false)
	if err != nil || !changed || n != 2 {
		t.Fatalf("sync: %v %d %v", changed, n, err)
	}
	b, _ := os.ReadFile(filepath.Join(dir, "deny.conf"))
	got := string(b)
	for _, want := range []string{"203.0.113.7 1;\n", "2001:db8:1:2::/64 1;\n"} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing %q in\n%s", want, got)
		}
	}
	for _, bad := range []string{"203.0.113.8", "203.0.113.9", "203.0.113.10", "203.0.113.11", "0x2222", "10.0.0.0", "passwd"} {
		if strings.Contains(got, bad) {
			t.Fatalf("%q must not be in\n%s", bad, got)
		}
	}
	// Unchanged state does not rewrite (so nginx is not reloaded needlessly).
	if changed, _, _ := e.Sync(context.Background(), in, now, false); changed {
		t.Fatal("unchanged state rewrote the file")
	}
	// Kill switch empties the file.
	if _, n, _ := e.Sync(context.Background(), in, now, true); n != 0 {
		t.Fatal("kill switch left entries")
	}
	leftovers, _ := filepath.Glob(filepath.Join(dir, ".abgard-deny-*"))
	if len(leftovers) != 0 {
		t.Fatalf("temporary files left: %v", leftovers)
	}
}

func TestDryRunWritesSideFileAndCapHolds(t *testing.T) {
	dir := t.TempDir()
	e, _ := New(Options{Path: filepath.Join(dir, "deny.conf"), MaxEntries: 1})
	now := time.Unix(1_800_000_000, 0)
	in := []core.Decision{
		dec("203.0.113.7", "ip", core.Proven, core.ActionBlock, core.ModeEnforce, time.Hour),
		dec("203.0.113.8", "ip", core.Proven, core.ActionBlock, core.ModeEnforce, time.Hour),
	}
	if _, n, err := e.Sync(context.Background(), in, now, false); err != nil || n != 1 {
		t.Fatal(n, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "deny.conf")); !os.IsNotExist(err) {
		t.Fatal("dry-run wrote the live file")
	}
	if _, err := os.Stat(filepath.Join(dir, "deny.conf.dryrun")); err != nil {
		t.Fatal("dry-run file missing")
	}
	if _, err := New(Options{Path: "relative.conf", MaxEntries: 1}); err == nil {
		t.Fatal("relative path accepted")
	}
}
