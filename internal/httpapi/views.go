package httpapi

import (
	"time"

	"github.com/smigi97/abgard/internal/core"
	"github.com/smigi97/abgard/internal/engine"
)

// DecisionView is the admin API form of a decision. Raw subject values are
// never returned.
type DecisionView struct {
	ID         string     `json:"id"`
	Subject    string     `json:"subject"`
	Provenance string     `json:"provenance"`
	Action     string     `json:"action"`
	Mode       string     `json:"mode"`
	Score      float64    `json:"score"`
	Offence    int        `json:"offence"`
	Reason     string     `json:"reason"`
	Rules      []string   `json:"rules"`
	Evidence   []string   `json:"evidence,omitempty"`
	CreatedBy  string     `json:"created_by"`
	CreatedAt  time.Time  `json:"created_at"`
	ExpiresAt  time.Time  `json:"expires_at"`
	RevokedAt  *time.Time `json:"revoked_at,omitempty"`
	RevokedBy  string     `json:"revoked_by,omitempty"`
}

func viewDecision(d core.Decision) DecisionView {
	return DecisionView{
		ID: d.ID, Subject: d.Subject.Key().String(), Provenance: d.Subject.Provenance.String(),
		Action: d.Action.String(), Mode: d.Mode.String(), Score: d.Score, Offence: d.Offence,
		Reason: d.Reason, Rules: d.Rules, Evidence: d.Evidence, CreatedBy: d.CreatedBy,
		CreatedAt: d.CreatedAt, ExpiresAt: d.ExpiresAt, RevokedAt: d.RevokedAt, RevokedBy: d.RevokedBy,
	}
}

// EventView is the admin API form of an event.
type EventView struct {
	ID          string            `json:"id"`
	Source      string            `json:"source"`
	Kind        string            `json:"kind"`
	Weight      float64           `json:"weight"`
	Subjects    []string          `json:"subjects"`
	Fields      map[string]string `json:"fields,omitempty"`
	EvidenceRef string            `json:"evidence_ref,omitempty"`
	OccurredAt  *time.Time        `json:"occurred_at,omitempty"`
	ReceivedAt  time.Time         `json:"received_at"`
}

// ExplanationView is the explain response.
type ExplanationView struct {
	Subject   string         `json:"subject"`
	Allowlist *AllowView     `json:"allowlist,omitempty"`
	Decisions []DecisionView `json:"decisions"`
	Events    []EventView    `json:"events"`
}

// AllowView is an allowlist entry.
type AllowView struct {
	Reason    string     `json:"reason"`
	AddedBy   string     `json:"added_by"`
	CreatedAt time.Time  `json:"created_at"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
}

func viewExplanation(x engine.Explanation) ExplanationView {
	v := ExplanationView{Subject: x.Key.String(), Decisions: []DecisionView{}, Events: []EventView{}}
	if x.Allow != nil {
		v.Allowlist = &AllowView{Reason: x.Allow.Reason, AddedBy: x.Allow.AddedBy, CreatedAt: x.Allow.CreatedAt, ExpiresAt: x.Allow.ExpiresAt}
	}
	for _, d := range x.Decisions {
		v.Decisions = append(v.Decisions, viewDecision(d))
	}
	for _, e := range x.Events {
		ev := EventView{ID: e.ID, Source: e.Source, Kind: e.Kind, Weight: e.Weight, EvidenceRef: e.EvidenceRef, ReceivedAt: e.ReceivedAt}
		for _, s := range e.Subjects {
			ev.Subjects = append(ev.Subjects, string(s.Kind)+":"+s.Hash.Short()+"/"+s.Provenance.String())
		}
		if len(e.Fields) > 0 {
			ev.Fields = map[string]string{}
			for _, f := range e.Fields {
				ev.Fields[f.Name] = f.Value
			}
		}
		if !e.OccurredAt.IsZero() {
			t := e.OccurredAt
			ev.OccurredAt = &t
		}
		v.Events = append(v.Events, ev)
	}
	return v
}

// IncidentView is the admin API form of an incident.
type IncidentView struct {
	ID             string         `json:"id"`
	Status         string         `json:"status"`
	Title          string         `json:"title"`
	Source         string         `json:"source"`
	Kinds          []string       `json:"kinds"`
	OpenedAt       time.Time      `json:"opened_at"`
	LastActivityAt time.Time      `json:"last_activity_at"`
	ClosedAt       *time.Time     `json:"closed_at,omitempty"`
	DecisionCount  int            `json:"decision_count"`
	EventCount     int            `json:"event_count"`
	SubjectCount   int            `json:"subject_count"`
	MaxAction      string         `json:"max_action"`
	Subjects       []string       `json:"subjects,omitempty"`
	Timeline       []DecisionView `json:"timeline,omitempty"`
}

func viewIncident(in core.Incident) IncidentView {
	v := IncidentView{
		ID: in.ID, Status: in.Status, Title: in.Title, Source: in.Source, Kinds: in.Kinds,
		OpenedAt: in.OpenedAt, LastActivityAt: in.LastActivityAt, ClosedAt: in.ClosedAt,
		DecisionCount: in.DecisionCount, EventCount: in.EventCount, SubjectCount: in.SubjectCount,
		MaxAction: in.MaxAction.String(),
	}
	for _, s := range in.Subjects {
		v.Subjects = append(v.Subjects, s.Key.String()+"/"+s.Provenance.String())
	}
	for _, d := range in.Decisions {
		v.Timeline = append(v.Timeline, viewDecision(d))
	}
	return v
}
