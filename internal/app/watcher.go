package app

import (
	"context"
	"time"

	"github.com/smigi97/abgard/internal/core"
	"github.com/smigi97/abgard/internal/engine"
)

// DependencyWatcher alerts when Postgres or Redis goes down or comes back.
// abgard keeps serving (checks fail open) but operators must know.
type DependencyWatcher struct {
	Engine *engine.Engine
	down   map[string]bool
}

// Check pings both stores and alerts on state changes only.
func (w *DependencyWatcher) Check(ctx context.Context) {
	if w.down == nil {
		w.down = map[string]bool{}
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	store, cache := w.Engine.PingStore(ctx), w.Engine.PingCache(ctx)
	w.transition("postgres", store != nil,
		"Postgres unreachable: abgard records no events or decisions; checks still answer from the cache.")
	w.transition("redis", cache != nil,
		"Redis unreachable: abgard is failing open (all checks allow) and refusing ingest.")
}

func (w *DependencyWatcher) transition(name string, isDown bool, downText string) {
	if isDown == w.down[name] {
		return
	}
	w.down[name] = isDown
	n := core.Notification{Type: "dependency.up", Severity: "info", Title: name + " recovered", Text: name + " is reachable again.", DedupeKey: name + ":up"}
	if isDown {
		n = core.Notification{Type: "dependency.down", Severity: "critical", Title: name + " down", Text: downText, DedupeKey: name + ":down"}
	}
	w.Engine.Alert(n)
}
