package engine

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/smigi97/abgard/internal/core"
	"github.com/smigi97/abgard/internal/id"
)

// IncidentOptions configure grouping.
type IncidentOptions struct {
	Enabled     bool
	QuietPeriod time.Duration // close after this long without new decisions
	GroupByKind bool          // also group by same source and event kind (IP rotation)
	MaxSubjects int           // subjects kept per incident
}

// incidentMu serializes grouping within one process so a burst does not
// open several incidents at once. Across instances the store's row lock
// keeps counters right; two instances may still open twin incidents.
var incidentMu sync.Mutex

// groupIncidents attaches new decisions to incidents. Failures are counted
// and logged but never fail ingest: decisions are already stored.
func (e *Engine) groupIncidents(ctx context.Context, created []core.Decision, evs []core.Event) {
	o := e.o.Incidents
	if !o.Enabled || len(created) == 0 {
		return
	}
	byID := make(map[string]core.Event, len(evs))
	for _, ev := range evs {
		byID[ev.ID] = ev
	}
	incidentMu.Lock()
	defer incidentMu.Unlock()
	for _, d := range created {
		if err := e.attach(ctx, d, byID, o); err != nil {
			e.o.Metrics.Inc("abgard_incident_errors_total")
			e.o.Logger.Warn("incident grouping failed", "decision", d.ID, "err", err)
		}
	}
}

func (e *Engine) attach(ctx context.Context, d core.Decision, byID map[string]core.Event, o IncidentOptions) error {
	now := e.o.Clock.Now()
	kinds := map[string]bool{}
	subjects := map[core.SubjectKey]core.IncidentSubject{d.Subject.Key(): {Key: d.Subject.Key(), Provenance: d.Subject.Provenance}}
	source := ""
	var eventIDs []string
	for _, eid := range d.Evidence {
		ev, ok := byID[eid]
		if !ok {
			continue
		}
		eventIDs = append(eventIDs, eid)
		kinds[ev.Kind] = true
		if source == "" {
			source = ev.Source
		}
		for _, s := range ev.Subjects {
			if _, seen := subjects[s.Key()]; !seen {
				subjects[s.Key()] = core.IncidentSubject{Key: s.Key(), Provenance: s.Provenance}
			}
		}
	}
	kindList := sortedKeys(kinds)
	var keys []core.SubjectKey
	var subs []core.IncidentSubject
	for k, s := range subjects {
		keys = append(keys, k)
		subs = append(subs, s)
	}
	sort.Slice(subs, func(i, j int) bool { return subs[i].Key.String() < subs[j].Key.String() })

	inc, err := e.o.Store.FindOpenIncident(ctx, core.IncidentMatch{
		Subjects: keys, Source: source, Kinds: kindList, GroupByKind: o.GroupByKind, ActiveSince: now.Add(-o.QuietPeriod),
	})
	if err != nil {
		return err
	}
	opened := false
	if inc == nil {
		n := core.Incident{ID: id.New(now), Title: title(kindList, source), Source: source, Kinds: kindList, OpenedAt: now}
		if err := e.o.Store.CreateIncident(ctx, n); err != nil {
			return err
		}
		inc, opened = &n, true
	}
	before, after, err := e.o.Store.AttachToIncident(ctx, inc.ID, core.IncidentAttach{
		Decision: d, EventIDs: eventIDs, Kinds: kindList, Subjects: subs, At: now, MaxSubjects: o.MaxSubjects,
	})
	if err != nil {
		return err
	}
	switch {
	case opened:
		e.o.Metrics.Inc("abgard_incidents_total", "transition", "opened")
		e.alert(incidentNote("incident.opened", "warning", "Incident opened", after, now))
	case after.MaxAction > before.MaxAction && after.MaxAction >= core.ActionBlock:
		e.o.Metrics.Inc("abgard_incidents_total", "transition", "escalated")
		e.alert(incidentNote("incident.escalated", "critical", "Incident escalated to block", after, now))
	}
	return nil
}

// CloseQuietIncidents closes incidents without activity for the quiet period.
func (e *Engine) CloseQuietIncidents(ctx context.Context) (int, error) {
	if !e.o.Incidents.Enabled {
		return 0, nil
	}
	now := e.o.Clock.Now()
	closed, err := e.o.Store.CloseQuietIncidents(ctx, now.Add(-e.o.Incidents.QuietPeriod), now)
	for _, in := range closed {
		e.o.Metrics.Inc("abgard_incidents_total", "transition", "closed")
		e.alert(incidentNote("incident.closed", "info", "Incident closed", in, now))
	}
	return len(closed), err
}

func (e *Engine) alert(n core.Notification) {
	if e.o.Alert != nil {
		e.o.Alert(n)
	}
}

// Alert sends an operator notification (used for dependency outages).
func (e *Engine) Alert(n core.Notification) {
	if n.At.IsZero() {
		n.At = e.o.Clock.Now()
	}
	e.alert(n)
}

func title(kinds []string, source string) string {
	k := strings.Join(kinds, ", ")
	if k == "" {
		k = "decisions"
	}
	if source == "" {
		return k
	}
	return k + " from " + source
}

// incidentNote builds a notification. It carries counts and names only,
// never raw subject values.
func incidentNote(typ, severity, head string, in core.Incident, now time.Time) core.Notification {
	text := fmt.Sprintf("%s: %s. %d decisions, %d events, %d subjects, strongest action %s.",
		head, in.Title, in.DecisionCount, in.EventCount, in.SubjectCount, in.MaxAction)
	if typ == "incident.closed" && in.ClosedAt != nil {
		text += fmt.Sprintf(" Lasted %s.", in.ClosedAt.Sub(in.OpenedAt).Round(time.Second))
	}
	return core.Notification{
		Type: typ, Severity: severity, Title: head + ": " + in.Title, Text: text,
		IncidentID: in.ID, DedupeKey: typ + ":" + in.ID, At: now,
	}
}

// ListIncidents lists incidents, newest activity first.
func (e *Engine) ListIncidents(ctx context.Context, status string, limit int) ([]core.Incident, error) {
	return e.o.Store.ListIncidents(ctx, status, limit)
}

// GetIncident returns an incident with its subjects and decisions.
func (e *Engine) GetIncident(ctx context.Context, id string) (core.Incident, error) {
	return e.o.Store.GetIncident(ctx, id, 500)
}

// TopSubjects returns the subjects with the strongest and most decisions since.
func (e *Engine) TopSubjects(ctx context.Context, since time.Duration, limit int) ([]core.SubjectCount, error) {
	return e.o.Store.TopSubjects(ctx, e.o.Clock.Now().Add(-since), limit)
}
