//go:build integration

// Run against a disposable database:
//
//	ABGARD_TEST_PG_DSN=postgres://... go test -tags integration ./internal/store/postgres/
package postgres

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/smigi97/abgard/internal/core"
	"github.com/smigi97/abgard/internal/id"
	"github.com/smigi97/abgard/migrations"
)

func open(t *testing.T) *Store {
	t.Helper()
	dsn := os.Getenv("ABGARD_TEST_PG_DSN")
	if dsn == "" {
		t.Skip("ABGARD_TEST_PG_DSN not set")
	}
	ctx := context.Background()
	s, err := Open(ctx, dsn, 4)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	if _, err := Migrate(ctx, s, migrations.FS); err != nil {
		t.Fatal(err)
	}
	// Migrations are idempotent.
	if applied, err := Migrate(ctx, s, migrations.FS); err != nil || len(applied) != 0 {
		t.Fatalf("second migrate: %v %v", applied, err)
	}
	return s
}

func hash(b byte) []byte {
	h := make([]byte, 32)
	for i := range h {
		h[i] = b
	}
	return h
}

// [T-15] The database itself refuses an enforcing decision on a claimed subject.
func TestClaimedEnforcementRejectedByDatabase(t *testing.T) {
	s := open(t)
	now := time.Now().UTC()
	_, err := s.pool.Exec(context.Background(), `INSERT INTO decisions (id, subject_kind, subject_hash, provenance, action, mode,
		score, offence, reason, rules, created_by, created_at, expires_at)
		VALUES ($1, 'wallet', $2, 0, 4, 1, 99, 1, 'forced', '{}', 'test', $3, $4)`,
		id.New(now), hash(1), now, now.Add(time.Hour))
	if err == nil {
		t.Fatal("database accepted a block on a claimed subject")
	}
	_, err = s.pool.Exec(context.Background(), `INSERT INTO decisions (id, subject_kind, subject_hash, subject_raw, provenance, action, mode,
		score, offence, reason, rules, created_by, created_at, expires_at)
		VALUES ($1, 'wallet', $2, '0xabc', 0, 1, 0, 1, 1, 'watch', '{}', 'test', $3, $4)`,
		id.New(now), hash(1), now, now.Add(time.Hour))
	if err == nil {
		t.Fatal("database stored a raw value for a claimed subject")
	}
}

// [T-20] The audit log cannot be changed or deleted.
func TestAuditLogAppendOnly(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	if err := s.RecordAudit(ctx, core.AuditEntry{At: time.Now(), Actor: "admin:t", Scope: "admin:write", Action: "test"}); err != nil {
		t.Fatal(err)
	}
	for _, sql := range []string{`UPDATE audit_log SET actor = 'x'`, `DELETE FROM audit_log`, `TRUNCATE audit_log`} {
		if _, err := s.pool.Exec(ctx, sql); err == nil {
			t.Fatalf("%s succeeded", sql)
		}
	}
}

// Round trip of the decision lifecycle, raw-value clearing and offences.
func TestDecisionLifecycle(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Millisecond)
	var h core.Hash
	copy(h[:], hash(byte(now.UnixNano())))
	subj := core.Subject{Kind: "ip", Hash: h, Raw: "203.0.113.9", Provenance: core.Proven}
	ev := core.Event{ID: id.New(now), Source: "shop", Kind: "claim.rejected", Weight: 4, Subjects: []core.Subject{subj},
		Fields: []core.Field{{Name: "tx_hash", Value: "0xdeadbeef"}}, ReceivedAt: now}
	if err := s.AppendEvents(ctx, []core.Event{ev}); err != nil {
		t.Fatal(err)
	}
	d := core.Decision{ID: id.New(now), Subject: subj, Action: core.ActionBlock, Mode: core.ModeEnforce, Score: 20, Offence: 1,
		Reason: "test", Rules: []string{"r"}, Evidence: []string{ev.ID}, CreatedBy: "rule:r", CreatedAt: now, ExpiresAt: now.Add(time.Minute)}
	if err := s.CreateDecision(ctx, d); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetDecision(ctx, d.ID)
	if err != nil || got.Subject.Raw != "203.0.113.9" || len(got.Evidence) != 1 {
		t.Fatalf("get: %+v %v", got, err)
	}
	evs, err := s.EventsBySubject(ctx, subj.Key(), 10)
	if err != nil || len(evs) != 1 || evs[0].Subjects[0].Raw != "" || evs[0].Fields[0].Value != "0xdeadbeef" {
		t.Fatalf("events: %+v %v", evs, err)
	}
	if n, _ := s.CountOffences(ctx, subj.Key(), core.ActionBlock, now.Add(-time.Hour), now); n != 0 {
		t.Fatal("active decision counted as a past offence")
	}
	later := now.Add(2 * time.Minute)
	if n, _ := s.CountOffences(ctx, subj.Key(), core.ActionBlock, now.Add(-time.Hour), later); n != 1 {
		t.Fatal("expired decision not counted")
	}
	if _, err := s.ClearRawValues(ctx, later); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.GetDecision(ctx, d.ID); got.Subject.Raw != "" {
		t.Fatal("raw value kept after expiry")
	}
	rev, err := s.RevokeDecision(ctx, d.ID, "admin:t", later)
	if err != nil || rev.RevokedAt == nil {
		t.Fatalf("revoke: %+v %v", rev, err)
	}
	if n, _ := s.CountOffences(ctx, subj.Key(), core.ActionBlock, now.Add(-time.Hour), later); n != 0 {
		t.Fatal("revoked decision counted as an offence")
	}
	if err := s.SetBool(ctx, "kill_switch", true, now); err != nil {
		t.Fatal(err)
	}
	if on, err := s.GetBool(ctx, "kill_switch"); err != nil || !on {
		t.Fatal("kill switch round trip", err)
	}
	_ = s.SetBool(ctx, "kill_switch", false, now)
}
