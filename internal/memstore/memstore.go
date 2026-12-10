// Package memstore implements every storage interface in memory. It exists
// for tests: it honours TTLs against an injectable clock and can simulate
// outages. It is not selectable in configuration.
package memstore

import (
	"context"
	"errors"
	"math"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/smigi97/abgard/internal/core"
)

// ErrDown simulates an unreachable dependency.
var ErrDown = errors.New("memstore: down")

// Store implements core.Store.
type Store struct {
	mu        sync.Mutex
	Down      bool
	events    []core.Event
	decisions []core.Decision
	allows    map[core.SubjectKey]core.AllowEntry
	Audits    []core.AuditEntry
	settings  map[string]bool
	incidents map[string]*memIncident
}

// NewStore returns an empty store.
func NewStore() *Store {
	return &Store{allows: map[core.SubjectKey]core.AllowEntry{}, settings: map[string]bool{}}
}

func (s *Store) lock() error {
	s.mu.Lock()
	if s.Down {
		s.mu.Unlock()
		return ErrDown
	}
	return nil
}

// SetDown toggles the simulated outage.
func (s *Store) SetDown(v bool) { s.mu.Lock(); s.Down = v; s.mu.Unlock() }

func (s *Store) Ping(context.Context) error {
	if err := s.lock(); err != nil {
		return err
	}
	s.mu.Unlock()
	return nil
}

func (s *Store) AppendEvents(_ context.Context, evs []core.Event) error {
	if err := s.lock(); err != nil {
		return err
	}
	defer s.mu.Unlock()
	s.events = append(s.events, evs...)
	return nil
}

func (s *Store) EventsBySubject(_ context.Context, k core.SubjectKey, limit int) ([]core.Event, error) {
	if err := s.lock(); err != nil {
		return nil, err
	}
	defer s.mu.Unlock()
	var out []core.Event
	for i := len(s.events) - 1; i >= 0 && len(out) < limit; i-- {
		for _, sub := range s.events[i].Subjects {
			if sub.Key() == k {
				out = append(out, stripRaw(s.events[i]))
				break
			}
		}
	}
	return out, nil
}

func (s *Store) EventsByID(_ context.Context, ids []string) ([]core.Event, error) {
	if err := s.lock(); err != nil {
		return nil, err
	}
	defer s.mu.Unlock()
	want := map[string]bool{}
	for _, id := range ids {
		want[id] = true
	}
	var out []core.Event
	for _, e := range s.events {
		if want[e.ID] {
			out = append(out, stripRaw(e))
		}
	}
	return out, nil
}

// Events persist no raw subject values, like the Postgres store.
func stripRaw(e core.Event) core.Event {
	subs := make([]core.Subject, len(e.Subjects))
	for i, sub := range e.Subjects {
		sub.Raw = ""
		subs[i] = sub
	}
	e.Subjects = subs
	return e
}

func (s *Store) PurgeEvents(_ context.Context, before time.Time) (int64, error) {
	if err := s.lock(); err != nil {
		return 0, err
	}
	defer s.mu.Unlock()
	kept := s.events[:0]
	var n int64
	for _, e := range s.events {
		if e.ReceivedAt.Before(before) {
			n++
			continue
		}
		kept = append(kept, e)
	}
	s.events = kept
	return n, nil
}

// EventCount returns how many events are stored.
func (s *Store) EventCount() int { s.mu.Lock(); defer s.mu.Unlock(); return len(s.events) }

func (s *Store) CreateDecision(_ context.Context, d core.Decision) error {
	if err := d.Validate(); err != nil { // mirrors the Postgres CHECK constraints
		return err
	}
	if err := s.lock(); err != nil {
		return err
	}
	defer s.mu.Unlock()
	s.decisions = append(s.decisions, d)
	return nil
}

func (s *Store) RevokeDecision(_ context.Context, id, by string, at time.Time) (core.Decision, error) {
	if err := s.lock(); err != nil {
		return core.Decision{}, err
	}
	defer s.mu.Unlock()
	for i := range s.decisions {
		if s.decisions[i].ID == id {
			if s.decisions[i].RevokedAt == nil {
				t := at
				s.decisions[i].RevokedAt, s.decisions[i].RevokedBy = &t, by
				s.decisions[i].Subject.Raw = ""
			}
			return s.decisions[i], nil
		}
	}
	return core.Decision{}, core.ErrNotFound
}

func (s *Store) GetDecision(_ context.Context, id string) (core.Decision, error) {
	if err := s.lock(); err != nil {
		return core.Decision{}, err
	}
	defer s.mu.Unlock()
	for _, d := range s.decisions {
		if d.ID == id {
			return d, nil
		}
	}
	return core.Decision{}, core.ErrNotFound
}

func (s *Store) filter(f func(core.Decision) bool, limit int) []core.Decision {
	var out []core.Decision
	for i := len(s.decisions) - 1; i >= 0 && len(out) < limit; i-- {
		if f(s.decisions[i]) {
			out = append(out, s.decisions[i])
		}
	}
	return out
}

func (s *Store) ActiveDecisions(_ context.Context, now time.Time, limit int) ([]core.Decision, error) {
	if err := s.lock(); err != nil {
		return nil, err
	}
	defer s.mu.Unlock()
	return s.filter(func(d core.Decision) bool { return d.Active(now) }, limit), nil
}

func (s *Store) ActiveFor(_ context.Context, k core.SubjectKey, now time.Time) ([]core.Decision, error) {
	if err := s.lock(); err != nil {
		return nil, err
	}
	defer s.mu.Unlock()
	return s.filter(func(d core.Decision) bool { return d.Subject.Key() == k && d.Active(now) }, math.MaxInt), nil
}

func (s *Store) DecisionsFor(_ context.Context, k core.SubjectKey, limit int) ([]core.Decision, error) {
	if err := s.lock(); err != nil {
		return nil, err
	}
	defer s.mu.Unlock()
	return s.filter(func(d core.Decision) bool { return d.Subject.Key() == k }, limit), nil
}

func (s *Store) CountOffences(_ context.Context, k core.SubjectKey, a core.Action, since, now time.Time) (int, error) {
	if err := s.lock(); err != nil {
		return 0, err
	}
	defer s.mu.Unlock()
	return len(s.filter(func(d core.Decision) bool {
		return d.Subject.Key() == k && d.Action == a && !d.CreatedAt.Before(since) && d.RevokedAt == nil && !d.ExpiresAt.After(now)
	}, math.MaxInt)), nil
}

func (s *Store) ClearRawValues(_ context.Context, now time.Time) (int64, error) {
	if err := s.lock(); err != nil {
		return 0, err
	}
	defer s.mu.Unlock()
	var n int64
	for i := range s.decisions {
		if !s.decisions[i].Active(now) && s.decisions[i].Subject.Raw != "" {
			s.decisions[i].Subject.Raw = ""
			n++
		}
	}
	return n, nil
}

func (s *Store) PurgeDecisions(_ context.Context, before time.Time) (int64, error) {
	if err := s.lock(); err != nil {
		return 0, err
	}
	defer s.mu.Unlock()
	kept := s.decisions[:0]
	var n int64
	for _, d := range s.decisions {
		if d.ExpiresAt.Before(before) {
			n++
			continue
		}
		kept = append(kept, d)
	}
	s.decisions = kept
	return n, nil
}

// AllDecisions returns every stored decision (for tests).
func (s *Store) AllDecisions() []core.Decision {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]core.Decision(nil), s.decisions...)
}

func (s *Store) AddAllow(_ context.Context, e core.AllowEntry) error {
	if err := s.lock(); err != nil {
		return err
	}
	defer s.mu.Unlock()
	// Same merge rules as the Postgres upsert.
	if old, ok := s.allows[e.Key]; ok {
		if strings.HasPrefix(old.AddedBy, "admin:") && !strings.HasPrefix(e.AddedBy, "admin:") {
			e.Reason, e.AddedBy = old.Reason, old.AddedBy
		}
		switch {
		case old.ExpiresAt == nil || e.ExpiresAt == nil:
			e.ExpiresAt = nil
		case old.ExpiresAt.After(*e.ExpiresAt):
			e.ExpiresAt = old.ExpiresAt
		}
	}
	s.allows[e.Key] = e
	return nil
}

func (s *Store) RemoveAllow(_ context.Context, k core.SubjectKey) error {
	if err := s.lock(); err != nil {
		return err
	}
	defer s.mu.Unlock()
	if _, ok := s.allows[k]; !ok {
		return core.ErrNotFound
	}
	delete(s.allows, k)
	return nil
}

func (s *Store) GetAllow(_ context.Context, k core.SubjectKey, now time.Time) (*core.AllowEntry, error) {
	if err := s.lock(); err != nil {
		return nil, err
	}
	defer s.mu.Unlock()
	e, ok := s.allows[k]
	if !ok || !e.Active(now) {
		return nil, nil
	}
	return &e, nil
}

func (s *Store) ActiveAllows(_ context.Context, now time.Time, limit int) ([]core.AllowEntry, error) {
	if err := s.lock(); err != nil {
		return nil, err
	}
	defer s.mu.Unlock()
	var out []core.AllowEntry
	for _, e := range s.allows {
		if e.Active(now) && len(out) < limit {
			out = append(out, e)
		}
	}
	return out, nil
}

func (s *Store) RecordAudit(_ context.Context, a core.AuditEntry) error {
	if err := s.lock(); err != nil {
		return err
	}
	defer s.mu.Unlock()
	s.Audits = append(s.Audits, a)
	return nil
}

// AuditCount returns the number of audit entries.
func (s *Store) AuditCount() int { s.mu.Lock(); defer s.mu.Unlock(); return len(s.Audits) }

func (s *Store) GetBool(_ context.Context, key string) (bool, error) {
	if err := s.lock(); err != nil {
		return false, err
	}
	defer s.mu.Unlock()
	return s.settings[key], nil
}

func (s *Store) SetBool(_ context.Context, key string, v bool, _ time.Time) error {
	if err := s.lock(); err != nil {
		return err
	}
	defer s.mu.Unlock()
	s.settings[key] = v
	return nil
}

// Cache implements DecisionCache, Counters, ScoreStore and ReplayCache with
// expiring keys. Every write requires a TTL, like the Redis adapter.
type Cache struct {
	mu    sync.Mutex
	clock core.Clock
	Down  bool
	keys  map[string]entry
}

type entry struct {
	val     any
	expires time.Time
}

// NewCache returns an empty cache using clk for expiry.
func NewCache(clk core.Clock) *Cache { return &Cache{clock: clk, keys: map[string]entry{}} }

// SetDown toggles the simulated outage.
func (c *Cache) SetDown(v bool) { c.mu.Lock(); c.Down = v; c.mu.Unlock() }

func (c *Cache) lock() error {
	c.mu.Lock()
	if c.Down {
		c.mu.Unlock()
		return ErrDown
	}
	return nil
}

func (c *Cache) get(k string) (any, bool) {
	e, ok := c.keys[k]
	if !ok {
		return nil, false
	}
	if !c.clock.Now().Before(e.expires) {
		delete(c.keys, k)
		return nil, false
	}
	return e.val, true
}

func (c *Cache) set(k string, v any, ttl time.Duration) {
	if ttl <= 0 {
		panic("memstore: key without TTL: " + k)
	}
	c.keys[k] = entry{val: v, expires: c.clock.Now().Add(ttl)}
}

// Keys returns live keys and their remaining TTLs (for tests).
func (c *Cache) Keys() map[string]time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := map[string]time.Duration{}
	now := c.clock.Now()
	for k, e := range c.keys {
		if now.Before(e.expires) {
			out[k] = e.expires.Sub(now)
		}
	}
	return out
}

// Put stores an arbitrary key (for tamper tests).
func (c *Cache) Put(k string, v any, ttl time.Duration) {
	c.mu.Lock()
	c.set(k, v, ttl)
	c.mu.Unlock()
}

func dkey(k core.SubjectKey) string { return "d:" + k.String() }
func akey(k core.SubjectKey) string { return "a:" + k.String() }

func (c *Cache) PutDecision(_ context.Context, k core.SubjectKey, d core.CachedDecision, now time.Time) error {
	if err := c.lock(); err != nil {
		return err
	}
	defer c.mu.Unlock()
	ttl := d.ExpiresAt.Sub(now)
	if ttl <= 0 {
		return nil
	}
	if old, ok := c.get(dkey(k)); ok {
		o := old.(core.CachedDecision)
		if core.Outranks(o.Mode, o.Action, d.Mode, d.Action) {
			return nil // keep the decision that outranks the new one
		}
	}
	c.set(dkey(k), d, ttl)
	return nil
}

func (c *Cache) DeleteDecision(_ context.Context, k core.SubjectKey) error {
	if err := c.lock(); err != nil {
		return err
	}
	defer c.mu.Unlock()
	delete(c.keys, dkey(k))
	return nil
}

func (c *Cache) PutAllow(_ context.Context, k core.SubjectKey, ttl time.Duration) error {
	if err := c.lock(); err != nil {
		return err
	}
	defer c.mu.Unlock()
	c.set(akey(k), true, ttl)
	return nil
}

func (c *Cache) DeleteAllow(_ context.Context, k core.SubjectKey) error {
	if err := c.lock(); err != nil {
		return err
	}
	defer c.mu.Unlock()
	delete(c.keys, akey(k))
	return nil
}

func (c *Cache) Lookup(_ context.Context, keys []core.SubjectKey) ([]core.LookupResult, error) {
	if err := c.lock(); err != nil {
		return nil, err
	}
	defer c.mu.Unlock()
	out := make([]core.LookupResult, len(keys))
	for i, k := range keys {
		out[i].Key = k
		if _, ok := c.get(akey(k)); ok {
			out[i].Allowlisted = true
		}
		if v, ok := c.get(dkey(k)); ok {
			d := v.(core.CachedDecision)
			out[i].Decision = &d
		}
	}
	return out, nil
}

func (c *Cache) PruneDecisions(_ context.Context, keep map[string]struct{}) (int, error) {
	if err := c.lock(); err != nil {
		return 0, err
	}
	defer c.mu.Unlock()
	n := 0
	for k, e := range c.keys {
		if !strings.HasPrefix(k, "d:") {
			continue
		}
		d, ok := e.val.(core.CachedDecision)
		if _, keepIt := keep[d.ID]; !ok || !keepIt {
			delete(c.keys, k)
			n++
		}
	}
	return n, nil
}

func (c *Cache) PruneAllows(_ context.Context, keep map[core.SubjectKey]struct{}) (int, error) {
	if err := c.lock(); err != nil {
		return 0, err
	}
	defer c.mu.Unlock()
	keepKeys := map[string]bool{}
	for k := range keep {
		keepKeys[akey(k)] = true
	}
	n := 0
	for k := range c.keys {
		if strings.HasPrefix(k, "a:") && !keepKeys[k] {
			delete(c.keys, k)
			n++
		}
	}
	return n, nil
}

func (c *Cache) Ping(context.Context) error {
	if err := c.lock(); err != nil {
		return err
	}
	c.mu.Unlock()
	return nil
}

func (c *Cache) Incr(_ context.Context, key string, window time.Duration, now time.Time) (int64, error) {
	if err := c.lock(); err != nil {
		return 0, err
	}
	defer c.mu.Unlock()
	bucket := now.UnixNano() / int64(window)
	k := "c:" + key + ":" + itoa(bucket)
	v, _ := c.get(k)
	n, _ := v.(int64)
	n++
	if _, ok := c.keys[k]; ok {
		e := c.keys[k]
		e.val = n
		c.keys[k] = e
	} else {
		c.set(k, n, window)
	}
	return n, nil
}

type score struct {
	v float64
	t time.Time
}

func (c *Cache) AddDecayed(_ context.Context, k core.SubjectKey, p core.Provenance, w float64, halfLife time.Duration, now time.Time) (float64, error) {
	if err := c.lock(); err != nil {
		return 0, err
	}
	defer c.mu.Unlock()
	key := "s:" + k.String() + ":" + p.String()
	cur := 0.0
	if v, ok := c.get(key); ok {
		s := v.(score)
		cur = s.v * math.Exp2(-float64(now.Sub(s.t))/float64(halfLife))
	}
	cur += w
	ttl := time.Duration(math.Log2(math.Max(cur, 0.02)/0.01)*float64(halfLife)) + time.Second
	if ttl > 7*24*time.Hour {
		ttl = 7 * 24 * time.Hour
	}
	c.set(key, score{v: cur, t: now}, ttl)
	return cur, nil
}

func (c *Cache) Remember(_ context.Context, keyID, nonce string, ttl time.Duration) (bool, error) {
	if err := c.lock(); err != nil {
		return false, err
	}
	defer c.mu.Unlock()
	k := "n:" + keyID + ":" + nonce
	if _, ok := c.get(k); ok {
		return false, nil
	}
	c.set(k, true, ttl)
	return true, nil
}

func itoa(n int64) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}

// SortedKeys is a test helper.
func SortedKeys(m map[string]time.Duration) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
