// Package detect holds the built-in detectors and their registry.
package detect

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"time"

	"github.com/smigi97/abgard/internal/core"
)

// Factory builds a detector from its JSON config.
type Factory func(name string, cfg json.RawMessage) (core.Detector, error)

var registry = map[string]Factory{
	"threshold": newThreshold,
	"velocity":  newVelocity,
	"pattern":   newPattern,
}

// Register adds a detector type. It is meant for init-time use by adapters.
func Register(typ string, f Factory) {
	if _, dup := registry[typ]; dup {
		panic("detector type registered twice: " + typ)
	}
	registry[typ] = f
}

// Build creates a detector of the given type.
func Build(typ, name string, cfg json.RawMessage) (core.Detector, error) {
	f, ok := registry[typ]
	if !ok {
		return nil, fmt.Errorf("unknown detector type %q", typ)
	}
	return f(name, cfg)
}

func decodeStrict(cfg json.RawMessage, v any) error {
	if len(cfg) == 0 {
		return errors.New("detector config is required")
	}
	dec := json.NewDecoder(bytes.NewReader(cfg))
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}

type duration time.Duration

func (d *duration) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	v, err := time.ParseDuration(s)
	if err != nil {
		return err
	}
	*d = duration(v)
	return nil
}

func kindSet(kinds []string) map[string]bool {
	m := make(map[string]bool, len(kinds))
	for _, k := range kinds {
		m[k] = true
	}
	return m
}

func subjectSet(kinds []string) map[core.SubjectKind]bool {
	if len(kinds) == 0 {
		return nil // all kinds
	}
	m := make(map[core.SubjectKind]bool, len(kinds))
	for _, k := range kinds {
		m[core.SubjectKind(k)] = true
	}
	return m
}

func wanted(set map[core.SubjectKind]bool, k core.SubjectKind) bool {
	return set == nil || set[k]
}

// threshold: each event of the listed kinds adds the event's weight to its
// subjects once at least Count such events were seen in Window.
type threshold struct {
	name     string
	kinds    map[string]bool
	subjects map[core.SubjectKind]bool
	window   time.Duration
	count    int64
}

type thresholdConfig struct {
	Kinds        []string `json:"kinds"`
	SubjectKinds []string `json:"subject_kinds"`
	Window       duration `json:"window"`
	Count        int64    `json:"count"`
}

func newThreshold(name string, raw json.RawMessage) (core.Detector, error) {
	var c thresholdConfig
	if err := decodeStrict(raw, &c); err != nil {
		return nil, fmt.Errorf("detector %s: %w", name, err)
	}
	if len(c.Kinds) == 0 || c.Count < 1 || time.Duration(c.Window) <= 0 || time.Duration(c.Window) > 7*24*time.Hour {
		return nil, fmt.Errorf("detector %s: kinds, count >= 1 and window in (0, 168h] are required", name)
	}
	return &threshold{name: name, kinds: kindSet(c.Kinds), subjects: subjectSet(c.SubjectKinds), window: time.Duration(c.Window), count: c.Count}, nil
}

func (t *threshold) Name() string { return t.name }

func (t *threshold) Detect(ctx context.Context, ev core.Event, c core.Counters) ([]core.Signal, error) {
	if !t.kinds[ev.Kind] || ev.Weight <= 0 {
		return nil, nil
	}
	var out []core.Signal
	for _, s := range ev.Subjects {
		if !wanted(t.subjects, s.Kind) {
			continue
		}
		n := int64(1)
		if t.count > 1 {
			var err error
			n, err = c.Incr(ctx, "v:"+t.name+":"+s.Key().String(), t.window, ev.ReceivedAt)
			if err != nil {
				return nil, err
			}
		}
		if n >= t.count {
			out = append(out, core.Signal{Rule: t.name, Subject: s, Weight: ev.Weight, EventIDs: []string{ev.ID}, Note: ev.Kind})
		}
	}
	return out, nil
}

// velocity: once a subject produced Limit events of the listed kinds within
// Window, every further event adds Weight.
type velocity struct {
	name     string
	kinds    map[string]bool
	subjects map[core.SubjectKind]bool
	window   time.Duration
	limit    int64
	weight   float64
}

type velocityConfig struct {
	Kinds        []string `json:"kinds"`
	SubjectKinds []string `json:"subject_kinds"`
	Window       duration `json:"window"`
	Limit        int64    `json:"limit"`
	Weight       float64  `json:"weight"`
}

func newVelocity(name string, raw json.RawMessage) (core.Detector, error) {
	var c velocityConfig
	if err := decodeStrict(raw, &c); err != nil {
		return nil, fmt.Errorf("detector %s: %w", name, err)
	}
	if len(c.Kinds) == 0 || c.Limit < 1 || c.Weight <= 0 || c.Weight > 1000 || time.Duration(c.Window) <= 0 || time.Duration(c.Window) > 7*24*time.Hour {
		return nil, fmt.Errorf("detector %s: kinds, limit >= 1, weight in (0, 1000] and window in (0, 168h] are required", name)
	}
	return &velocity{name: name, kinds: kindSet(c.Kinds), subjects: subjectSet(c.SubjectKinds), window: time.Duration(c.Window), limit: c.Limit, weight: c.Weight}, nil
}

func (v *velocity) Name() string { return v.name }

func (v *velocity) Detect(ctx context.Context, ev core.Event, c core.Counters) ([]core.Signal, error) {
	if !v.kinds[ev.Kind] {
		return nil, nil
	}
	var out []core.Signal
	for _, s := range ev.Subjects {
		if !wanted(v.subjects, s.Kind) {
			continue
		}
		n, err := c.Incr(ctx, "v:"+v.name+":"+s.Key().String(), v.window, ev.ReceivedAt)
		if err != nil {
			return nil, err
		}
		if n >= v.limit {
			out = append(out, core.Signal{Rule: v.name, Subject: s, Weight: v.weight, EventIDs: []string{ev.ID}, Note: "rate " + strconv.FormatInt(n, 10) + " per " + v.window.String()})
		}
	}
	return out, nil
}

// pattern: evidence fields that look fabricated add Weight to the event's
// proven subjects (the party that sent them). Values are only examples in
// config; nothing application-specific is built in.
type pattern struct {
	name   string
	kinds  map[string]bool // empty: all kinds
	fields map[string]bool
	sKinds map[core.SubjectKind]bool // subject values to test as well
	preds  []predicate
	weight float64
}

type predicate struct {
	label string
	test  func(string) bool
}

type patternConfig struct {
	Kinds      []string `json:"kinds"`
	Fields     []string `json:"fields"`
	Subjects   []string `json:"subject_kinds"` // also test these subjects' values
	Weight     float64  `json:"weight"`
	Regex      []string `json:"regex"`       // RE2: linear time, no catastrophic backtracking
	InSet      []string `json:"in_set"`      // exact values, compared lower-cased
	RepeatFrac float64  `json:"repeat_frac"` // > 0: flag if one character makes up at least this fraction
	MinEntropy float64  `json:"min_entropy"` // > 0: flag if Shannon entropy (bits/char) is below this
	MinLength  int      `json:"min_length"`  // repeat/entropy checks apply from this length (default 8)
}

func newPattern(name string, raw json.RawMessage) (core.Detector, error) {
	var c patternConfig
	if err := decodeStrict(raw, &c); err != nil {
		return nil, fmt.Errorf("detector %s: %w", name, err)
	}
	if len(c.Fields)+len(c.Subjects) == 0 || c.Weight <= 0 || c.Weight > 1000 {
		return nil, fmt.Errorf("detector %s: fields or subject_kinds, and weight in (0, 1000] are required", name)
	}
	if c.MinLength == 0 {
		c.MinLength = 8
	}
	p := &pattern{name: name, kinds: kindSet(c.Kinds), fields: kindSet(c.Fields), sKinds: map[core.SubjectKind]bool{}, weight: c.Weight}
	for _, k := range c.Subjects {
		p.sKinds[core.SubjectKind(k)] = true
	}
	for i, r := range c.Regex {
		if len(r) > 512 {
			return nil, fmt.Errorf("detector %s: regex %d too long", name, i)
		}
		re, err := regexp.Compile(r)
		if err != nil {
			return nil, fmt.Errorf("detector %s: regex %d: %w", name, i, err)
		}
		p.preds = append(p.preds, predicate{label: "regex" + strconv.Itoa(i), test: re.MatchString})
	}
	if len(c.InSet) > 0 {
		set := map[string]bool{}
		for _, s := range c.InSet {
			set[toLower(s)] = true
		}
		p.preds = append(p.preds, predicate{label: "in_set", test: func(v string) bool { return set[toLower(v)] }})
	}
	if c.RepeatFrac > 0 {
		if c.RepeatFrac > 1 {
			return nil, fmt.Errorf("detector %s: repeat_frac must be in (0, 1]", name)
		}
		min, frac := c.MinLength, c.RepeatFrac
		p.preds = append(p.preds, predicate{label: "repeat", test: func(v string) bool { return len(v) >= min && maxCharFrac(v) >= frac }})
	}
	if c.MinEntropy > 0 {
		min, e := c.MinLength, c.MinEntropy
		p.preds = append(p.preds, predicate{label: "low_entropy", test: func(v string) bool { return len(v) >= min && entropy(v) < e }})
	}
	if len(p.preds) == 0 {
		return nil, fmt.Errorf("detector %s: at least one predicate is required", name)
	}
	return p, nil
}

func (p *pattern) Name() string { return p.name }

func (p *pattern) Detect(_ context.Context, ev core.Event, _ core.Counters) ([]core.Signal, error) {
	if len(p.kinds) > 0 && !p.kinds[ev.Kind] {
		return nil, nil
	}
	var hits []string
	check := func(name, value string) {
		for _, pr := range p.preds {
			if pr.test(value) {
				hits = append(hits, name+"~"+pr.label)
				return
			}
		}
	}
	for _, f := range ev.Fields {
		if p.fields[f.Name] {
			check(f.Name, f.Value)
		}
	}
	for _, s := range ev.Subjects {
		if p.sKinds[s.Kind] && s.Raw != "" {
			check("subject."+string(s.Kind), s.Raw)
		}
	}
	if len(hits) == 0 {
		return nil, nil
	}
	var out []core.Signal
	for _, s := range ev.Subjects {
		if s.Provenance != core.Proven {
			continue
		}
		out = append(out, core.Signal{Rule: p.name, Subject: s, Weight: p.weight, EventIDs: []string{ev.ID}, Note: joinNote(hits)})
	}
	return out, nil
}

func joinNote(h []string) string {
	s := ""
	for i, x := range h {
		if i > 0 {
			s += ","
		}
		s += x
	}
	return s
}

func toLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 32
		}
	}
	return string(b)
}

func maxCharFrac(v string) float64 {
	counts := map[rune]int{}
	n, max := 0, 0
	for _, r := range toLower(v) {
		counts[r]++
		n++
		if counts[r] > max {
			max = counts[r]
		}
	}
	if n == 0 {
		return 0
	}
	return float64(max) / float64(n)
}

func entropy(v string) float64 {
	counts := map[rune]int{}
	n := 0
	for _, r := range v {
		counts[r]++
		n++
	}
	if n == 0 {
		return 0
	}
	e := 0.0
	for _, c := range counts {
		p := float64(c) / float64(n)
		e -= p * math.Log2(p)
	}
	return e
}
