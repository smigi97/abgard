package memstore

import (
	"context"
	"sort"
	"time"

	"github.com/smigi97/abgard/internal/core"
)

type memIncident struct {
	inc       core.Incident
	decisions map[string]bool
	events    map[string]bool
	subjects  map[core.SubjectKey]core.IncidentSubject
}

func (s *Store) incidentsMap() map[string]*memIncident {
	if s.incidents == nil {
		s.incidents = map[string]*memIncident{}
	}
	return s.incidents
}

func (s *Store) FindOpenIncident(_ context.Context, m core.IncidentMatch) (*core.Incident, error) {
	if err := s.lock(); err != nil {
		return nil, err
	}
	defer s.mu.Unlock()
	want := map[core.SubjectKey]bool{}
	for _, k := range m.Subjects {
		want[k] = true
	}
	var best *memIncident
	for _, mi := range s.incidentsMap() {
		if mi.inc.Status != core.IncidentOpen || mi.inc.LastActivityAt.Before(m.ActiveSince) {
			continue
		}
		match := false
		for k := range mi.subjects {
			if want[k] {
				match = true
				break
			}
		}
		if !match && m.GroupByKind && mi.inc.Source == m.Source {
			for _, a := range mi.inc.Kinds {
				for _, b := range m.Kinds {
					if a == b {
						match = true
					}
				}
			}
		}
		if match && (best == nil || mi.inc.LastActivityAt.After(best.inc.LastActivityAt)) {
			best = mi
		}
	}
	if best == nil {
		return nil, nil
	}
	in := best.inc
	return &in, nil
}

func (s *Store) CreateIncident(_ context.Context, in core.Incident) error {
	if err := s.lock(); err != nil {
		return err
	}
	defer s.mu.Unlock()
	in.Status, in.LastActivityAt = core.IncidentOpen, in.OpenedAt
	s.incidentsMap()[in.ID] = &memIncident{inc: in, decisions: map[string]bool{}, events: map[string]bool{}, subjects: map[core.SubjectKey]core.IncidentSubject{}}
	return nil
}

func (s *Store) AttachToIncident(_ context.Context, id string, a core.IncidentAttach) (core.Incident, core.Incident, error) {
	if err := s.lock(); err != nil {
		return core.Incident{}, core.Incident{}, err
	}
	defer s.mu.Unlock()
	mi, ok := s.incidentsMap()[id]
	if !ok {
		return core.Incident{}, core.Incident{}, core.ErrNotFound
	}
	before := mi.inc
	mi.decisions[a.Decision.ID] = true
	for _, e := range a.EventIDs {
		mi.events[e] = true
	}
	for _, sub := range a.Subjects {
		if len(mi.subjects) >= a.MaxSubjects {
			break
		}
		if _, ok := mi.subjects[sub.Key]; !ok {
			sub.FirstSeen = a.At
			mi.subjects[sub.Key] = sub
		}
	}
	kinds := map[string]bool{}
	for _, k := range append(append([]string{}, mi.inc.Kinds...), a.Kinds...) {
		kinds[k] = true
	}
	mi.inc.Kinds = mi.inc.Kinds[:0]
	for k := range kinds {
		mi.inc.Kinds = append(mi.inc.Kinds, k)
	}
	sort.Strings(mi.inc.Kinds)
	if a.At.After(mi.inc.LastActivityAt) {
		mi.inc.LastActivityAt = a.At
	}
	mi.inc.DecisionCount, mi.inc.EventCount, mi.inc.SubjectCount = len(mi.decisions), len(mi.events), len(mi.subjects)
	if a.Decision.Action > mi.inc.MaxAction {
		mi.inc.MaxAction = a.Decision.Action
	}
	return before, mi.inc, nil
}

func (s *Store) CloseQuietIncidents(_ context.Context, quietSince, now time.Time) ([]core.Incident, error) {
	if err := s.lock(); err != nil {
		return nil, err
	}
	defer s.mu.Unlock()
	var out []core.Incident
	for _, mi := range s.incidentsMap() {
		if mi.inc.Status == core.IncidentOpen && mi.inc.LastActivityAt.Before(quietSince) {
			t := now
			mi.inc.Status, mi.inc.ClosedAt = core.IncidentClosed, &t
			out = append(out, mi.inc)
		}
	}
	return out, nil
}

func (s *Store) ListIncidents(_ context.Context, status string, limit int) ([]core.Incident, error) {
	if err := s.lock(); err != nil {
		return nil, err
	}
	defer s.mu.Unlock()
	var out []core.Incident
	for _, mi := range s.incidentsMap() {
		if status == "" || mi.inc.Status == status {
			out = append(out, mi.inc)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].LastActivityAt.After(out[j].LastActivityAt) })
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (s *Store) GetIncident(_ context.Context, id string, maxSubjects int) (core.Incident, error) {
	if err := s.lock(); err != nil {
		return core.Incident{}, err
	}
	defer s.mu.Unlock()
	mi, ok := s.incidentsMap()[id]
	if !ok {
		return core.Incident{}, core.ErrNotFound
	}
	in := mi.inc
	for _, sub := range mi.subjects {
		if len(in.Subjects) < maxSubjects {
			in.Subjects = append(in.Subjects, sub)
		}
	}
	sort.Slice(in.Subjects, func(i, j int) bool { return in.Subjects[i].Key.String() < in.Subjects[j].Key.String() })
	for _, d := range s.decisions {
		if mi.decisions[d.ID] {
			in.Decisions = append(in.Decisions, d)
		}
	}
	sort.Slice(in.Decisions, func(i, j int) bool { return in.Decisions[i].CreatedAt.Before(in.Decisions[j].CreatedAt) })
	return in, nil
}

func (s *Store) TopSubjects(_ context.Context, since time.Time, limit int) ([]core.SubjectCount, error) {
	if err := s.lock(); err != nil {
		return nil, err
	}
	defer s.mu.Unlock()
	agg := map[core.SubjectKey]*core.SubjectCount{}
	for _, d := range s.decisions {
		if d.CreatedAt.Before(since) {
			continue
		}
		c, ok := agg[d.Subject.Key()]
		if !ok {
			c = &core.SubjectCount{Key: d.Subject.Key()}
			agg[d.Subject.Key()] = c
		}
		c.Decisions++
		if d.Action > c.MaxAction {
			c.MaxAction = d.Action
		}
	}
	var out []core.SubjectCount
	for _, c := range agg {
		out = append(out, *c)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].MaxAction != out[j].MaxAction {
			return out[i].MaxAction > out[j].MaxAction
		}
		return out[i].Decisions > out[j].Decisions
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (s *Store) PurgeIncidents(_ context.Context, before time.Time) (int64, error) {
	if err := s.lock(); err != nil {
		return 0, err
	}
	defer s.mu.Unlock()
	var n int64
	for id, mi := range s.incidentsMap() {
		if mi.inc.ClosedAt != nil && mi.inc.ClosedAt.Before(before) {
			delete(s.incidents, id)
			n++
		}
	}
	return n, nil
}
