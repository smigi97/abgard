package core

import (
	"context"
	"time"
)

// Clock is injectable time.
type Clock interface{ Now() time.Time }

// RawFact is an authenticated, size-limited input before normalization.
type RawFact struct {
	Source     string        // set by the authenticated transport
	Attests    []SubjectKind // kinds this source may prove
	Body       []byte
	ReceivedAt time.Time
}

// Normalizer maps a raw fact to events.
type Normalizer interface {
	Normalize(ctx context.Context, f RawFact) ([]Event, error)
}

// Counters are bounded, expiring windowed counters.
type Counters interface {
	// Incr increments the counter for key in the fixed window containing now
	// and returns the new count. The key expires after the window.
	Incr(ctx context.Context, key string, window time.Duration, now time.Time) (int64, error)
}

// Detector turns an event into signals.
type Detector interface {
	Name() string
	Detect(ctx context.Context, ev Event, c Counters) ([]Signal, error)
}

// ScoreStore keeps decaying scores per subject.
type ScoreStore interface {
	// AddDecayed decays the stored score to now using halfLife, adds w and
	// returns the new score. Proven and claimed evidence are scored
	// separately, so claimed input can never raise a proven score. The
	// stored value must expire.
	AddDecayed(ctx context.Context, k SubjectKey, p Provenance, w float64, halfLife time.Duration, now time.Time) (float64, error)
}

// EventStore is durable event history.
type EventStore interface {
	AppendEvents(ctx context.Context, evs []Event) error
	EventsBySubject(ctx context.Context, k SubjectKey, limit int) ([]Event, error)
	EventsByID(ctx context.Context, ids []string) ([]Event, error)
	PurgeEvents(ctx context.Context, before time.Time) (int64, error)
}

// DecisionStore is the source of truth for decisions.
type DecisionStore interface {
	CreateDecision(ctx context.Context, d Decision) error
	RevokeDecision(ctx context.Context, id, by string, at time.Time) (Decision, error)
	GetDecision(ctx context.Context, id string) (Decision, error)
	ActiveDecisions(ctx context.Context, now time.Time, limit int) ([]Decision, error)
	ActiveFor(ctx context.Context, k SubjectKey, now time.Time) ([]Decision, error)
	DecisionsFor(ctx context.Context, k SubjectKey, limit int) ([]Decision, error)
	// CountOffences counts earlier decisions with this action for k, created
	// after since, that ran their course: expired by now and not revoked.
	// Revoked decisions are false positives and must not escalate.
	CountOffences(ctx context.Context, k SubjectKey, a Action, since, now time.Time) (int, error)
	// ClearRawValues nulls raw subject values of decisions no longer active.
	ClearRawValues(ctx context.Context, now time.Time) (int64, error)
	PurgeDecisions(ctx context.Context, before time.Time) (int64, error)
}

// AllowlistStore holds proven-good subjects.
type AllowlistStore interface {
	AddAllow(ctx context.Context, e AllowEntry) error
	RemoveAllow(ctx context.Context, k SubjectKey) error
	GetAllow(ctx context.Context, k SubjectKey, now time.Time) (*AllowEntry, error)
	ActiveAllows(ctx context.Context, now time.Time, limit int) ([]AllowEntry, error)
}

// AuditLog is append-only.
type AuditLog interface {
	RecordAudit(ctx context.Context, a AuditEntry) error
}

// Settings holds runtime switches such as the kill switch.
type Settings interface {
	GetBool(ctx context.Context, key string) (bool, error)
	SetBool(ctx context.Context, key string, v bool, at time.Time) error
}

// IncidentMatch says how to find the open incident a decision belongs to.
type IncidentMatch struct {
	Subjects    []SubjectKey
	Source      string
	Kinds       []string
	GroupByKind bool      // also match the same source and an overlapping kind
	ActiveSince time.Time // incident must have had activity since then
}

// IncidentAttach describes what a decision adds to an incident.
type IncidentAttach struct {
	Decision    Decision
	EventIDs    []string
	Kinds       []string
	Subjects    []IncidentSubject
	At          time.Time
	MaxSubjects int
}

// IncidentStore keeps incidents.
type IncidentStore interface {
	FindOpenIncident(ctx context.Context, m IncidentMatch) (*Incident, error)
	CreateIncident(ctx context.Context, inc Incident) error
	// AttachToIncident links the decision and returns the incident before and after.
	AttachToIncident(ctx context.Context, id string, a IncidentAttach) (before, after Incident, err error)
	CloseQuietIncidents(ctx context.Context, quietSince, now time.Time) ([]Incident, error)
	ListIncidents(ctx context.Context, status string, limit int) ([]Incident, error)
	GetIncident(ctx context.Context, id string, maxSubjects int) (Incident, error)
	TopSubjects(ctx context.Context, since time.Time, limit int) ([]SubjectCount, error)
	PurgeIncidents(ctx context.Context, before time.Time) (int64, error)
}

// Store groups the durable stores (one Postgres adapter implements all).
type Store interface {
	EventStore
	DecisionStore
	AllowlistStore
	AuditLog
	Settings
	IncidentStore
	Ping(ctx context.Context) error
}

// Notifier delivers alerts (webhook, later others).
type Notifier interface {
	Name() string
	Notify(ctx context.Context, n Notification) error
}

// CachedDecision is the compact form kept in the hot cache.
type CachedDecision struct {
	ID        string
	Action    Action
	Mode      Mode
	ExpiresAt time.Time
}

// LookupResult is what the cache knows about one subject.
type LookupResult struct {
	Key         SubjectKey
	Allowlisted bool
	Decision    *CachedDecision
}

// DecisionCache answers "is X blocked?" quickly. Every key it writes expires.
type DecisionCache interface {
	PutDecision(ctx context.Context, k SubjectKey, d CachedDecision, now time.Time) error
	DeleteDecision(ctx context.Context, k SubjectKey) error
	PutAllow(ctx context.Context, k SubjectKey, ttl time.Duration) error
	DeleteAllow(ctx context.Context, k SubjectKey) error
	Lookup(ctx context.Context, keys []SubjectKey) ([]LookupResult, error)
	// PruneDecisions deletes cached decisions whose ids are not in keep.
	PruneDecisions(ctx context.Context, keep map[string]struct{}) (int, error)
	// PruneAllows deletes cached allow markers whose keys are not in keep.
	PruneAllows(ctx context.Context, keep map[SubjectKey]struct{}) (int, error)
	Ping(ctx context.Context) error
}

// Enforcer pushes the full desired state of active decisions somewhere else
// (a file, an edge list). Sync must be idempotent; killed means the global
// kill switch is on and nothing may be enforced.
type Enforcer interface {
	Name() string
	Sync(ctx context.Context, active []Decision, now time.Time, killed bool) (changed bool, entries int, err error)
}

// ReplayCache remembers nonces for the signature window.
type ReplayCache interface {
	// Remember returns false if the nonce was already seen.
	Remember(ctx context.Context, keyID, nonce string, ttl time.Duration) (bool, error)
}
