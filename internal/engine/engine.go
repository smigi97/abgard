// Package engine runs the pipeline: normalize, store, detect, score, decide,
// and answers checks from the decision cache.
package engine

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"github.com/smigi97/abgard/internal/core"
	"github.com/smigi97/abgard/internal/id"
	"github.com/smigi97/abgard/internal/metrics"
	"github.com/smigi97/abgard/internal/subject"
)

// KillSwitchKey is the settings key of the global kill switch.
const KillSwitchKey = "kill_switch"

// Options configure an Engine.
type Options struct {
	Clock      core.Clock
	Normalizer core.Normalizer
	Detectors  []core.Detector
	Store      core.Store
	Cache      core.DecisionCache
	Counters   core.Counters
	Scores     core.ScoreStore
	Hasher     *subject.Hasher
	Policy     Policy
	// AllowlistTTL per event kind: proven subjects of AutoAllowKinds in such
	// events are allowlisted for that long.
	AllowlistTTL   map[string]time.Duration
	AutoAllowKinds []core.SubjectKind
	RawKinds       []core.SubjectKind // kinds whose raw value is kept while a decision is active
	Enforce        bool               // global enforcement; false = dry-run
	MaxScoreTTL    time.Duration
	Incidents      IncidentOptions
	// Alert receives operator notifications. It must not block.
	Alert   func(core.Notification)
	Logger  *slog.Logger
	Metrics *metrics.Registry
}

// Engine is safe for concurrent use.
type Engine struct {
	o         Options
	autoAllow map[core.SubjectKind]bool
	raw       map[core.SubjectKind]bool
	kill      atomic.Bool
}

// New validates options and returns an engine.
func New(o Options) (*Engine, error) {
	if o.Clock == nil || o.Normalizer == nil || o.Store == nil || o.Cache == nil || o.Counters == nil || o.Scores == nil || o.Hasher == nil {
		return nil, errors.New("engine: missing dependency")
	}
	if len(o.Policy.Ladder) == 0 || o.Policy.HalfLife <= 0 || o.Policy.MaxTTL <= 0 {
		return nil, errors.New("engine: invalid policy")
	}
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	if o.Metrics == nil {
		o.Metrics = metrics.New()
	}
	if o.MaxScoreTTL == 0 {
		o.MaxScoreTTL = 7 * 24 * time.Hour
	}
	e := &Engine{o: o, autoAllow: map[core.SubjectKind]bool{}, raw: map[core.SubjectKind]bool{}}
	for _, k := range o.AutoAllowKinds {
		e.autoAllow[k] = true
	}
	for _, k := range o.RawKinds {
		e.raw[k] = true
	}
	describe(o.Metrics)
	return e, nil
}

func describe(m *metrics.Registry) {
	m.Describe("abgard_events_total", "counter", "Events accepted by kind.")
	m.Describe("abgard_ingest_rejected_total", "counter", "Ingest requests rejected by reason.")
	m.Describe("abgard_decisions_total", "counter", "Decisions created by action and mode.")
	m.Describe("abgard_checks_total", "counter", "Check answers by result.")
	m.Describe("abgard_fail_open_total", "counter", "Checks answered allow because a dependency failed.")
	m.Describe("abgard_cache_write_errors_total", "counter", "Decision cache writes that failed (repaired by reconcile).")
	m.Describe("abgard_incidents_total", "counter", "Incidents by transition (opened, escalated, closed).")
	m.Describe("abgard_incident_errors_total", "counter", "Incident grouping failures (decisions are unaffected).")
}

// Metrics returns the engine's registry.
func (e *Engine) Metrics() *metrics.Registry { return e.o.Metrics }

// KillSwitch reports whether enforcement is globally disabled.
func (e *Engine) KillSwitch() bool { return e.kill.Load() }

// SetKillSwitch persists and applies the kill switch.
func (e *Engine) SetKillSwitch(ctx context.Context, on bool) error {
	if err := e.o.Store.SetBool(ctx, KillSwitchKey, on, e.o.Clock.Now()); err != nil {
		return err
	}
	e.kill.Store(on)
	return nil
}

// RefreshSettings reloads the kill switch from the store. On error the last
// known value is kept.
func (e *Engine) RefreshSettings(ctx context.Context) error {
	on, err := e.o.Store.GetBool(ctx, KillSwitchKey)
	if err != nil {
		return err
	}
	e.kill.Store(on)
	return nil
}

// ForceKillSwitch sets the in-process kill switch (from the environment at start).
func (e *Engine) ForceKillSwitch(on bool) { e.kill.Store(on) }

// IngestResult summarizes one ingest call.
type IngestResult struct {
	Accepted  int
	Decisions int
}

// Ingest normalizes, stores and scores a raw fact.
func (e *Engine) Ingest(ctx context.Context, f core.RawFact) (IngestResult, error) {
	evs, err := e.o.Normalizer.Normalize(ctx, f)
	if err != nil {
		return IngestResult{}, err
	}
	if err := e.o.Store.AppendEvents(ctx, evs); err != nil {
		return IngestResult{}, fmt.Errorf("%w: storing events: %v", core.ErrUnavailable, err)
	}
	for _, ev := range evs {
		e.o.Metrics.Inc("abgard_events_total", "kind", ev.Kind)
	}
	if err := e.autoAllowlist(ctx, evs); err != nil {
		return IngestResult{Accepted: len(evs)}, err
	}
	var sigs []core.Signal
	for _, ev := range evs {
		for _, d := range e.o.Detectors {
			s, err := d.Detect(ctx, ev, e.o.Counters)
			if err != nil {
				return IngestResult{Accepted: len(evs)}, fmt.Errorf("%w: detector %s: %v", core.ErrUnavailable, d.Name(), err)
			}
			sigs = append(sigs, s...)
		}
	}
	created, err := e.evaluate(ctx, sigs)
	e.groupIncidents(ctx, created, evs)
	return IngestResult{Accepted: len(evs), Decisions: len(created)}, err
}

func (e *Engine) autoAllowlist(ctx context.Context, evs []core.Event) error {
	now := e.o.Clock.Now()
	for _, ev := range evs {
		ttl := e.o.AllowlistTTL[ev.Kind]
		if ttl <= 0 {
			continue
		}
		for _, s := range ev.Subjects {
			if s.Provenance != core.Proven || !e.autoAllow[s.Kind] {
				continue
			}
			exp := now.Add(ttl)
			entry := core.AllowEntry{Key: s.Key(), Reason: "event " + ev.Kind + " " + ev.ID, AddedBy: "rule:auto-allowlist", CreatedAt: now, ExpiresAt: &exp}
			if err := e.o.Store.AddAllow(ctx, entry); err != nil {
				return fmt.Errorf("%w: allowlist: %v", core.ErrUnavailable, err)
			}
			if err := e.o.Cache.PutAllow(ctx, s.Key(), ttl); err != nil {
				e.o.Metrics.Inc("abgard_cache_write_errors_total")
			}
		}
	}
	return nil
}

type group struct {
	subject core.Subject
	weight  float64
	rules   map[string]bool
	events  map[string]bool
	notes   []string
}

// evaluate scores signals and creates decisions. Proven and claimed
// evidence for the same subject are grouped and scored separately.
func (e *Engine) evaluate(ctx context.Context, sigs []core.Signal) ([]core.Decision, error) {
	groups := map[string]*group{}
	var order []string
	for _, s := range sigs {
		if s.Weight <= 0 {
			continue
		}
		k := s.Subject.Key().String() + "/" + s.Subject.Provenance.String()
		g, ok := groups[k]
		if !ok {
			g = &group{subject: s.Subject, rules: map[string]bool{}, events: map[string]bool{}}
			groups[k] = g
			order = append(order, k)
		}
		g.weight += s.Weight
		g.rules[s.Rule] = true
		for _, id := range s.EventIDs {
			g.events[id] = true
		}
		if s.Note != "" && len(g.notes) < 5 {
			g.notes = append(g.notes, s.Rule+": "+s.Note)
		}
	}
	var created []core.Decision
	for _, k := range order {
		d, err := e.decide(ctx, groups[k])
		if err != nil {
			return created, err
		}
		if d != nil {
			created = append(created, *d)
		}
	}
	return created, nil
}

func (e *Engine) decide(ctx context.Context, g *group) (*core.Decision, error) {
	now := e.o.Clock.Now()
	s := g.subject
	score, err := e.o.Scores.AddDecayed(ctx, s.Key(), s.Provenance, g.weight, e.o.Policy.HalfLife, now)
	if err != nil {
		return nil, fmt.Errorf("%w: score: %v", core.ErrUnavailable, err)
	}
	step, ok := e.o.Policy.StepFor(score)
	if !ok {
		return nil, nil
	}
	action := step.Action
	// Block poisoning: claimed subjects never get more than watch.
	if max := core.MaxActionFor(s.Provenance); action > max {
		action = max
	}
	allow, err := e.o.Store.GetAllow(ctx, s.Key(), now)
	if err != nil {
		return nil, fmt.Errorf("%w: allowlist: %v", core.ErrUnavailable, err)
	}
	if allow != nil && action > core.ActionWatch {
		action = core.ActionWatch
	}
	active, err := e.o.Store.ActiveFor(ctx, s.Key(), now)
	if err != nil {
		return nil, fmt.Errorf("%w: decisions: %v", core.ErrUnavailable, err)
	}
	mode := core.ModeDryRun
	if e.o.Enforce {
		mode = core.ModeEnforce
	}
	for _, d := range active {
		// Covered only by a decision at least as strong that is enforced, or
		// when the new one would be dry-run anyway.
		if d.Action >= action && (d.Mode == core.ModeEnforce || mode == core.ModeDryRun) {
			return nil, nil
		}
	}
	offence := 1
	if action >= core.ActionThrottle {
		n, err := e.o.Store.CountOffences(ctx, s.Key(), action, now.Add(-e.o.Policy.OffenceWindow), now)
		if err != nil {
			return nil, fmt.Errorf("%w: offences: %v", core.ErrUnavailable, err)
		}
		offence = n + 1
	}
	ttl := e.o.Policy.TTLFor(Step{Action: action, TTL: ttlForAction(e.o.Policy, action, step)}, offence)
	subj := s
	if !e.raw[s.Kind] || s.Provenance != core.Proven {
		subj.Raw = ""
	}
	rules := sortedKeys(g.rules)
	d := core.Decision{
		ID:        id.New(now),
		Subject:   subj,
		Action:    action,
		Mode:      mode,
		Score:     score,
		Offence:   offence,
		Reason:    reason(rules, g.notes, allow != nil),
		Rules:     rules,
		Evidence:  sortedKeys(g.events),
		CreatedBy: "rule:" + strings.Join(rules, "+"),
		CreatedAt: now,
		ExpiresAt: now.Add(ttl),
	}
	if len(d.CreatedBy) > 200 {
		d.CreatedBy = d.CreatedBy[:200]
	}
	if err := d.Validate(); err != nil {
		return nil, err
	}
	if err := e.o.Store.CreateDecision(ctx, d); err != nil {
		return nil, fmt.Errorf("%w: create decision: %v", core.ErrUnavailable, err)
	}
	e.o.Metrics.Inc("abgard_decisions_total", "action", d.Action.String(), "mode", d.Mode.String())
	if err := e.o.Cache.PutDecision(ctx, d.Subject.Key(), cached(d), now); err != nil {
		e.o.Metrics.Inc("abgard_cache_write_errors_total")
		e.o.Logger.Warn("decision cache write failed; reconcile will repair", "decision", d.ID, "err", err)
	}
	e.o.Logger.Info("decision", "id", d.ID, "subject_kind", d.Subject.Kind, "subject", d.Subject.Hash.Short(),
		"provenance", d.Subject.Provenance.String(), "action", d.Action.String(), "mode", d.Mode.String(),
		"score", d.Score, "offence", d.Offence, "expires_at", d.ExpiresAt, "rules", d.Rules)
	return &d, nil
}

// ttlForAction picks the TTL of the ladder step matching the (possibly
// capped) action, falling back to the reached step's TTL.
func ttlForAction(p Policy, a core.Action, reached Step) time.Duration {
	for _, s := range p.Ladder {
		if s.Action == a {
			return s.TTL
		}
	}
	return reached.TTL
}

func reason(rules, notes []string, allowlisted bool) string {
	r := "rules " + strings.Join(rules, ",")
	if len(notes) > 0 {
		r += "; " + strings.Join(notes, "; ")
	}
	if allowlisted {
		r += "; capped at watch: subject is allowlisted"
	}
	if len(r) > 1000 {
		r = r[:1000]
	}
	return r
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func cached(d core.Decision) core.CachedDecision {
	return core.CachedDecision{ID: d.ID, Action: d.Action, Mode: d.Mode, ExpiresAt: d.ExpiresAt}
}

// Answer is the result of a check.
type Answer struct {
	Action     core.Action
	Would      core.Action // the action dry-run or a disabled responder would have taken
	Until      time.Time
	DecisionID string
	FailOpen   bool
}

// Check answers for the given subjects. enforce is the responder's own
// enforcement flag. Any cache failure answers allow (fail open).
func (e *Engine) Check(ctx context.Context, keys []core.SubjectKey, enforce bool) Answer {
	now := e.o.Clock.Now()
	res, err := e.o.Cache.Lookup(ctx, keys)
	if err != nil {
		e.o.Metrics.Inc("abgard_fail_open_total", "reason", "cache")
		e.o.Metrics.Inc("abgard_checks_total", "result", "fail_open")
		return Answer{Action: core.ActionAllow, FailOpen: true}
	}
	for _, r := range res {
		if r.Allowlisted {
			e.o.Metrics.Inc("abgard_checks_total", "result", "allowlisted")
			return Answer{Action: core.ActionAllow}
		}
	}
	var best *core.CachedDecision
	for _, r := range res {
		d := r.Decision
		if d == nil || !now.Before(d.ExpiresAt) || d.Action < core.ActionThrottle {
			continue
		}
		if best == nil || core.Outranks(d.Mode, d.Action, best.Mode, best.Action) {
			best = d
		}
	}
	if best == nil {
		e.o.Metrics.Inc("abgard_checks_total", "result", "allow")
		return Answer{Action: core.ActionAllow}
	}
	if best.Mode == core.ModeEnforce && enforce && !e.kill.Load() {
		e.o.Metrics.Inc("abgard_checks_total", "result", best.Action.String())
		return Answer{Action: best.Action, Until: best.ExpiresAt, DecisionID: best.ID}
	}
	e.o.Metrics.Inc("abgard_checks_total", "result", "would_"+best.Action.String())
	return Answer{Action: core.ActionAllow, Would: best.Action, Until: best.ExpiresAt, DecisionID: best.ID}
}

// SubjectKey hashes a raw value into a lookup key.
func (e *Engine) SubjectKey(kind core.SubjectKind, raw string) (core.SubjectKey, error) {
	n, err := e.o.Hasher.Normalize(kind, raw)
	if err != nil {
		return core.SubjectKey{}, err
	}
	return core.SubjectKey{Kind: kind, Hash: e.o.Hasher.Hash(kind, n)}, nil
}

// Revoke revokes a decision and refreshes the cache for its subject.
func (e *Engine) Revoke(ctx context.Context, decisionID, by string) (core.Decision, error) {
	now := e.o.Clock.Now()
	d, err := e.o.Store.RevokeDecision(ctx, decisionID, by, now)
	if err != nil {
		return d, err
	}
	if err := e.refreshSubject(ctx, d.Subject.Key(), now); err != nil {
		e.o.Metrics.Inc("abgard_cache_write_errors_total")
		return d, fmt.Errorf("decision revoked, but the cache refresh failed (reconcile will repair): %w", err)
	}
	return d, nil
}

// RevokeSubject revokes every active decision for a subject.
func (e *Engine) RevokeSubject(ctx context.Context, k core.SubjectKey, by string) (int, error) {
	now := e.o.Clock.Now()
	active, err := e.o.Store.ActiveFor(ctx, k, now)
	if err != nil {
		return 0, err
	}
	for _, d := range active {
		if _, err := e.o.Store.RevokeDecision(ctx, d.ID, by, now); err != nil {
			return 0, err
		}
	}
	return len(active), e.refreshSubject(ctx, k, now)
}

func (e *Engine) refreshSubject(ctx context.Context, k core.SubjectKey, now time.Time) error {
	if err := e.o.Cache.DeleteDecision(ctx, k); err != nil {
		return err
	}
	rest, err := e.o.Store.ActiveFor(ctx, k, now)
	if err != nil {
		return err
	}
	if best := strongest(rest); best != nil {
		return e.o.Cache.PutDecision(ctx, k, cached(*best), now)
	}
	return nil
}

func strongest(ds []core.Decision) *core.Decision {
	var best *core.Decision
	for i := range ds {
		if best == nil || core.Outranks(ds[i].Mode, ds[i].Action, best.Mode, best.Action) ||
			ds[i].Mode == best.Mode && ds[i].Action == best.Action && ds[i].ExpiresAt.After(best.ExpiresAt) {
			best = &ds[i]
		}
	}
	return best
}

// AllowAdd allowlists a subject.
func (e *Engine) AllowAdd(ctx context.Context, k core.SubjectKey, reason, by string, ttl time.Duration) error {
	now := e.o.Clock.Now()
	entry := core.AllowEntry{Key: k, Reason: reason, AddedBy: by, CreatedAt: now}
	cacheTTL := 24 * time.Hour
	if ttl > 0 {
		exp := now.Add(ttl)
		entry.ExpiresAt = &exp
		if ttl < cacheTTL {
			cacheTTL = ttl
		}
	}
	if err := e.o.Store.AddAllow(ctx, entry); err != nil {
		return err
	}
	return e.o.Cache.PutAllow(ctx, k, cacheTTL)
}

// AllowRemove removes a subject from the allowlist.
func (e *Engine) AllowRemove(ctx context.Context, k core.SubjectKey) error {
	if err := e.o.Store.RemoveAllow(ctx, k); err != nil {
		return err
	}
	return e.o.Cache.DeleteAllow(ctx, k)
}

// Explanation lists everything known about a subject.
type Explanation struct {
	Key       core.SubjectKey
	Allow     *core.AllowEntry
	Decisions []core.Decision
	Events    []core.Event
}

// Explain returns decisions, the allowlist entry and recent events for k.
func (e *Engine) Explain(ctx context.Context, k core.SubjectKey, limit int) (Explanation, error) {
	now := e.o.Clock.Now()
	x := Explanation{Key: k}
	var err error
	if x.Allow, err = e.o.Store.GetAllow(ctx, k, now); err != nil {
		return x, err
	}
	if x.Decisions, err = e.o.Store.DecisionsFor(ctx, k, limit); err != nil {
		return x, err
	}
	x.Events, err = e.o.Store.EventsBySubject(ctx, k, limit)
	return x, err
}

// Reconcile rewrites the cache from the store: active decisions and allow
// entries are put, anything else is pruned. It repairs lost writes, Redis
// restarts and tampering.
func (e *Engine) Reconcile(ctx context.Context, limit int) error {
	now := e.o.Clock.Now()
	ds, err := e.o.Store.ActiveDecisions(ctx, now, limit)
	if err != nil {
		return err
	}
	bySubject := map[core.SubjectKey][]core.Decision{}
	for _, d := range ds {
		bySubject[d.Subject.Key()] = append(bySubject[d.Subject.Key()], d)
	}
	keep := map[string]struct{}{}
	for k, list := range bySubject {
		best := strongest(list)
		keep[best.ID] = struct{}{}
		if err := e.o.Cache.PutDecision(ctx, k, cached(*best), now); err != nil {
			return err
		}
	}
	if _, err := e.o.Cache.PruneDecisions(ctx, keep); err != nil {
		return err
	}
	allows, err := e.o.Store.ActiveAllows(ctx, now, limit)
	if err != nil {
		return err
	}
	keepAllow := map[core.SubjectKey]struct{}{}
	for _, a := range allows {
		ttl := 24 * time.Hour
		if a.ExpiresAt != nil && a.ExpiresAt.Sub(now) < ttl {
			ttl = a.ExpiresAt.Sub(now)
		}
		if ttl <= 0 {
			continue
		}
		keepAllow[a.Key] = struct{}{}
		if err := e.o.Cache.PutAllow(ctx, a.Key, ttl); err != nil {
			return err
		}
	}
	_, err = e.o.Cache.PruneAllows(ctx, keepAllow)
	return err
}

// Maintain clears raw values of inactive decisions and applies retention.
func (e *Engine) Maintain(ctx context.Context, eventRetention, decisionRetention time.Duration) error {
	now := e.o.Clock.Now()
	if _, err := e.o.Store.ClearRawValues(ctx, now); err != nil {
		return err
	}
	if _, err := e.o.Store.PurgeEvents(ctx, now.Add(-eventRetention)); err != nil {
		return err
	}
	if _, err := e.o.Store.PurgeDecisions(ctx, now.Add(-decisionRetention)); err != nil {
		return err
	}
	_, err := e.o.Store.PurgeIncidents(ctx, now.Add(-decisionRetention))
	return err
}

// Normalize returns the canonical form of a raw subject value.
func (e *Engine) Normalize(kind core.SubjectKind, raw string) (string, error) {
	return e.o.Hasher.Normalize(kind, raw)
}

// PingStore checks Postgres.
func (e *Engine) PingStore(ctx context.Context) error { return e.o.Store.Ping(ctx) }

// PingCache checks Redis.
func (e *Engine) PingCache(ctx context.Context) error { return e.o.Cache.Ping(ctx) }

// Ready checks both dependencies.
func (e *Engine) Ready(ctx context.Context) error {
	return errors.Join(e.o.Store.Ping(ctx), e.o.Cache.Ping(ctx))
}

// ActiveDecisions lists active decisions.
func (e *Engine) ActiveDecisions(ctx context.Context, limit int) ([]core.Decision, error) {
	return e.o.Store.ActiveDecisions(ctx, e.o.Clock.Now(), limit)
}

// GetDecision returns one decision.
func (e *Engine) GetDecision(ctx context.Context, id string) (core.Decision, error) {
	return e.o.Store.GetDecision(ctx, id)
}

// Audit records an admin action.
func (e *Engine) Audit(ctx context.Context, a core.AuditEntry) error {
	if a.At.IsZero() {
		a.At = e.o.Clock.Now()
	}
	return e.o.Store.RecordAudit(ctx, a)
}

// Now returns the engine clock's time.
func (e *Engine) Now() time.Time { return e.o.Clock.Now() }
