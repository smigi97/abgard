package app

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/smigi97/abgard/internal/core"
)

type flakyEnforcer struct {
	fail bool
	got  [][]core.Decision
}

func (f *flakyEnforcer) Name() string { return "flaky" }

func (f *flakyEnforcer) Sync(_ context.Context, ds []core.Decision, _ time.Time, _ bool) (bool, int, error) {
	if f.fail {
		return false, 0, errors.New("edge unreachable")
	}
	f.got = append(f.got, ds)
	return true, len(ds), nil
}

// A failing enforcer alerts once after three failures and once on recovery.
func TestEnforcerFailureAlerts(t *testing.T) {
	h := newHarness(t, nil)
	f := &flakyEnforcer{fail: true}
	h.parts.Enforcers = append(h.parts.Enforcers, enforcerLoop{e: f, interval: time.Minute})
	for i := 0; i < 5; i++ {
		h.parts.SyncEnforcers(context.Background())
	}
	f.fail = false
	h.parts.SyncEnforcers(context.Background())
	h.parts.SyncEnforcers(context.Background())
	if got := strings.Join(h.alerts.types(), ","); got != "enforcer.failing,enforcer.recovered" {
		t.Fatalf("alerts %s", got)
	}
	if h.parts.Engine.Metrics().Get("abgard_enforcer_errors_total", "enforcer", "flaky") != 5 {
		t.Fatal("failures not counted")
	}
}
