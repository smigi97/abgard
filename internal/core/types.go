// Package core holds abgard's domain types and the interfaces adapters implement.
// It imports only the standard library and nothing application-specific.
package core

import (
	"encoding/hex"
	"errors"
	"fmt"
	"time"
)

// SubjectKind is a config-declared identifier type such as "ip", "account" or
// "wallet". Core treats kinds as opaque strings.
type SubjectKind string

// Provenance says whether a subject's value was proven by the reporting party.
type Provenance uint8

const (
	// Claimed values came from attacker-controllable input (a body field).
	// They may raise scrutiny but never cause enforcement (block poisoning).
	Claimed Provenance = 0
	// Proven values come from a trusted IP resolution, an authenticated
	// session or a server-issued token, attested by an authenticated source.
	Proven Provenance = 1
)

func (p Provenance) String() string {
	if p == Proven {
		return "proven"
	}
	return "claimed"
}

// Hash is HMAC-SHA256(pepper, kind || 0x00 || normalized value).
type Hash [32]byte

func (h Hash) String() string { return hex.EncodeToString(h[:]) }

// Short is a log-safe prefix of the hash.
func (h Hash) Short() string { return hex.EncodeToString(h[:6]) }

// ParseHash parses a hex-encoded hash.
func ParseHash(s string) (Hash, error) {
	var h Hash
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != len(h) {
		return h, errors.New("invalid subject hash")
	}
	copy(h[:], b)
	return h, nil
}

// Subject is one identifier attached to an event or a decision.
type Subject struct {
	Kind       SubjectKind
	Hash       Hash
	Raw        string // normalized value; persisted only where an enforcer needs it
	Provenance Provenance
}

// Key identifies a subject independent of provenance.
func (s Subject) Key() SubjectKey { return SubjectKey{Kind: s.Kind, Hash: s.Hash} }

// SubjectKey is the (kind, hash) pair used for lookups.
type SubjectKey struct {
	Kind SubjectKind
	Hash Hash
}

func (k SubjectKey) String() string { return string(k.Kind) + ":" + k.Hash.String() }

// Field is a redacted, bounded evidence value.
type Field struct {
	Name  string
	Value string
}

// Event is the normalized form of a raw fact.
type Event struct {
	ID          string // UUIDv7
	Source      string // from the authenticated key, never from the body
	Kind        string
	Weight      float64
	Subjects    []Subject
	Fields      []Field // used by detectors; stored only if the field is listed as storable
	EvidenceRef string  // opaque pointer into the reporting app
	OccurredAt  time.Time
	ReceivedAt  time.Time
}

// Signal is a detector's finding about one subject.
type Signal struct {
	Rule     string
	Subject  Subject
	Weight   float64
	EventIDs []string
	Note     string
}

// Action is a rung on the countermeasure ladder, ordered by severity.
type Action uint8

const (
	ActionAllow Action = iota
	ActionWatch
	ActionThrottle
	ActionChallenge
	ActionBlock
)

var actionNames = [...]string{"allow", "watch", "throttle", "challenge", "block"}

func (a Action) String() string {
	if int(a) < len(actionNames) {
		return actionNames[a]
	}
	return fmt.Sprintf("action(%d)", a)
}

// ParseAction parses an action name.
func ParseAction(s string) (Action, error) {
	for i, n := range actionNames {
		if n == s {
			return Action(i), nil
		}
	}
	return 0, fmt.Errorf("unknown action %q", s)
}

// MaxActionFor is the strongest action a subject of this provenance may get.
// This is the block-poisoning invariant; Postgres enforces it again.
func MaxActionFor(p Provenance) Action {
	if p == Proven {
		return ActionBlock
	}
	return ActionWatch
}

// Mode records whether enforcement was enabled when the decision was made.
type Mode uint8

const (
	ModeDryRun  Mode = 0
	ModeEnforce Mode = 1
)

func (m Mode) String() string {
	if m == ModeEnforce {
		return "enforce"
	}
	return "dry-run"
}

// Outranks reports whether a decision with (mode a, action aa) takes
// precedence over one with (mode b, action ba): an enforcing decision beats
// any dry-run one, then the stronger action wins. Used wherever one decision
// per subject is chosen, so a dry-run decision never hides an enforcing one.
func Outranks(a Mode, aa Action, b Mode, ba Action) bool {
	if a != b {
		return a == ModeEnforce
	}
	return aa > ba
}

// Decision is a countermeasure against one subject. Every decision expires.
type Decision struct {
	ID        string
	Subject   Subject
	Action    Action
	Mode      Mode
	Score     float64
	Offence   int
	Reason    string
	Rules     []string
	Evidence  []string // event ids
	CreatedBy string   // "rule:<id>" or "admin:<token name>"
	CreatedAt time.Time
	ExpiresAt time.Time
	RevokedAt *time.Time
	RevokedBy string
}

// Active reports whether the decision is in force at t.
func (d Decision) Active(t time.Time) bool {
	return d.RevokedAt == nil && t.Before(d.ExpiresAt)
}

// Validate checks invariants that must hold for every stored decision.
func (d Decision) Validate() error {
	if d.Action > MaxActionFor(d.Subject.Provenance) {
		return ErrClaimedEnforcement
	}
	if !d.ExpiresAt.After(d.CreatedAt) {
		return errors.New("decision must expire after it is created")
	}
	if d.Action == ActionAllow {
		return errors.New("allow is not a storable decision")
	}
	return nil
}

// AllowEntry marks a subject as proven-good: it is never auto-enforced.
type AllowEntry struct {
	Key       SubjectKey
	Reason    string
	AddedBy   string
	CreatedAt time.Time
	ExpiresAt *time.Time
}

// Active reports whether the entry applies at t.
func (a AllowEntry) Active(t time.Time) bool { return a.ExpiresAt == nil || t.Before(*a.ExpiresAt) }

// AuditEntry records an administrative action.
type AuditEntry struct {
	At        time.Time
	Actor     string
	Scope     string
	Action    string
	Target    string
	Details   map[string]string
	RequestID string
}

// Errors shared across packages.
var (
	ErrClaimedEnforcement = errors.New("claimed subjects cannot be enforced")
	ErrNotFound           = errors.New("not found")
	ErrUnavailable        = errors.New("dependency unavailable")
)

// Incident groups related decisions in a burst: decisions whose events share
// a subject, or (optionally) come from the same source with the same event
// kind, while the incident is active. It closes after a quiet period.
type Incident struct {
	ID             string
	Status         string // "open" or "closed"
	Title          string
	Source         string
	Kinds          []string
	OpenedAt       time.Time
	LastActivityAt time.Time
	ClosedAt       *time.Time
	DecisionCount  int
	EventCount     int
	SubjectCount   int
	MaxAction      Action
	// Loaded by GetIncident only.
	Subjects  []IncidentSubject
	Decisions []Decision
}

// Incident statuses.
const (
	IncidentOpen   = "open"
	IncidentClosed = "closed"
)

// IncidentSubject is one subject seen in an incident.
type IncidentSubject struct {
	Key        SubjectKey
	Provenance Provenance
	FirstSeen  time.Time
}

// SubjectCount is a subject and how many decisions it received.
type SubjectCount struct {
	Key       SubjectKey
	Decisions int
	MaxAction Action
}

// Notification is an alert for operators. It must never carry raw
// identifiers or secrets.
type Notification struct {
	Type       string // incident.opened, incident.escalated, incident.closed, dependency.down, dependency.up
	Severity   string // info, warning, critical
	Title      string
	Text       string
	IncidentID string
	DedupeKey  string
	At         time.Time
}
