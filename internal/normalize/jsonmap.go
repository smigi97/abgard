// Package normalize maps raw JSON facts to core events using config-driven
// field paths. It enforces size, depth and character limits before and after
// decoding.
package normalize

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"

	"github.com/smigi97/abgard/internal/core"
	"github.com/smigi97/abgard/internal/subject"
)

// Mapping says where each part of an event is found in one item of the
// events array. Paths are dot-separated object keys.
type Mapping struct {
	EventsPath   string            `json:"events_path"`
	Kind         string            `json:"kind"`
	Subjects     map[string]string `json:"subjects"`      // subject kind -> path
	FieldsObject string            `json:"fields_object"` // path to an object whose scalar members become fields
	Fields       map[string]string `json:"fields"`        // field name -> path
	EvidenceRef  string            `json:"evidence_ref"`
	OccurredAt   string            `json:"occurred_at"`
}

// DefaultMapping matches the canonical body:
//
//	{"events":[{"kind":"...","subjects":{"ip":"..."},"fields":{...},"evidence_ref":"...","occurred_at":"RFC3339"}]}
func DefaultMapping(kinds []core.SubjectKind) Mapping {
	m := Mapping{EventsPath: "events", Kind: "kind", FieldsObject: "fields", EvidenceRef: "evidence_ref", OccurredAt: "occurred_at", Subjects: map[string]string{}}
	for _, k := range kinds {
		m.Subjects[string(k)] = "subjects." + string(k)
	}
	return m
}

// Limits bound what one request may contain.
type Limits struct {
	MaxEvents   int
	MaxSubjects int
	MaxFields   int
	MaxFieldLen int
	MaxDepth    int
	MaxTokens   int
}

// EventKinds gives the weight of each allowed event kind.
type EventKinds map[string]float64

// JSONMap is the config-driven normalizer.
type JSONMap struct {
	hasher   *subject.Hasher
	kinds    EventKinds
	limits   Limits
	mappings map[string]Mapping // by source name
	newID    func(time.Time) string
}

// New returns a normalizer. mappings holds one entry per source.
func New(h *subject.Hasher, kinds EventKinds, limits Limits, mappings map[string]Mapping, newID func(time.Time) string) (*JSONMap, error) {
	if limits.MaxTokens == 0 {
		limits.MaxTokens = 20000
	}
	for src, m := range mappings {
		if m.EventsPath == "" || m.Kind == "" || len(m.Subjects) == 0 {
			return nil, fmt.Errorf("mapping for source %s needs events_path, kind and subjects", src)
		}
		for k := range m.Subjects {
			if !h.Known(core.SubjectKind(k)) {
				return nil, fmt.Errorf("mapping for source %s: unknown subject kind %q", src, k)
			}
		}
		for f := range m.Fields {
			if !fieldNameRe.MatchString(f) {
				return nil, fmt.Errorf("mapping for source %s: invalid field name %q", src, f)
			}
		}
	}
	return &JSONMap{hasher: h, kinds: kinds, limits: limits, mappings: mappings, newID: newID}, nil
}

var fieldNameRe = regexp.MustCompile(`^[a-z0-9_.-]{1,64}$`)

// ErrInvalid wraps every rejection caused by the input.
var ErrInvalid = errors.New("invalid event payload")

func invalid(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, a...))
}

// Normalize implements core.Normalizer.
func (n *JSONMap) Normalize(_ context.Context, f core.RawFact) ([]core.Event, error) {
	m, ok := n.mappings[f.Source]
	if !ok {
		return nil, fmt.Errorf("no mapping for source %s", f.Source)
	}
	if err := CheckShape(f.Body, n.limits.MaxDepth, n.limits.MaxTokens); err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(f.Body))
	dec.UseNumber()
	var root any
	if err := dec.Decode(&root); err != nil {
		return nil, invalid("malformed JSON")
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, invalid("trailing data after JSON value")
	}
	items, ok := lookup(root, m.EventsPath).([]any)
	if !ok || len(items) == 0 {
		return nil, invalid("%s must be a non-empty array", m.EventsPath)
	}
	if len(items) > n.limits.MaxEvents {
		return nil, invalid("too many events (max %d)", n.limits.MaxEvents)
	}
	attests := map[core.SubjectKind]bool{}
	for _, k := range f.Attests {
		attests[k] = true
	}
	out := make([]core.Event, 0, len(items))
	for i, it := range items {
		ev, err := n.one(m, it, f, attests)
		if err != nil {
			return nil, fmt.Errorf("event %d: %w", i, err)
		}
		out = append(out, ev)
	}
	return out, nil
}

func (n *JSONMap) one(m Mapping, item any, f core.RawFact, attests map[core.SubjectKind]bool) (core.Event, error) {
	obj, ok := item.(map[string]any)
	if !ok {
		return core.Event{}, invalid("event must be an object")
	}
	kind, ok := lookup(obj, m.Kind).(string)
	if !ok {
		return core.Event{}, invalid("kind must be a string")
	}
	weight, known := n.kinds[kind]
	if !known {
		return core.Event{}, invalid("unknown event kind")
	}
	ev := core.Event{
		ID:         n.newID(f.ReceivedAt),
		Source:     f.Source,
		Kind:       kind,
		Weight:     weight,
		ReceivedAt: f.ReceivedAt,
	}
	for sk, path := range m.Subjects {
		v := lookup(obj, path)
		if v == nil {
			continue
		}
		raw, ok := scalar(v)
		if !ok {
			return core.Event{}, invalid("subject %s must be a string or number", sk)
		}
		kind := core.SubjectKind(sk)
		prov := core.Claimed
		if attests[kind] {
			prov = core.Proven
		}
		s, err := n.hasher.Make(kind, raw, prov)
		if err != nil {
			return core.Event{}, invalid("subject %s: %v", sk, err)
		}
		ev.Subjects = append(ev.Subjects, s)
	}
	if len(ev.Subjects) == 0 {
		return core.Event{}, invalid("event has no subjects")
	}
	if len(ev.Subjects) > n.limits.MaxSubjects {
		return core.Event{}, invalid("too many subjects (max %d)", n.limits.MaxSubjects)
	}
	sortSubjects(ev.Subjects)

	fields := map[string]string{}
	if m.FieldsObject != "" {
		if fo, ok := lookup(obj, m.FieldsObject).(map[string]any); ok {
			for name, v := range fo {
				if err := n.addField(fields, name, v); err != nil {
					return core.Event{}, err
				}
			}
		} else if lookup(obj, m.FieldsObject) != nil {
			return core.Event{}, invalid("%s must be an object", m.FieldsObject)
		}
	}
	for name, path := range m.Fields {
		if v := lookup(obj, path); v != nil {
			if err := n.addField(fields, name, v); err != nil {
				return core.Event{}, err
			}
		}
	}
	for name, v := range fields {
		ev.Fields = append(ev.Fields, core.Field{Name: name, Value: v})
	}
	sortFields(ev.Fields)

	if m.EvidenceRef != "" {
		if v := lookup(obj, m.EvidenceRef); v != nil {
			s, ok := v.(string)
			if !ok || len(s) > 128 || subject.CheckText(s) != nil {
				return core.Event{}, invalid("evidence_ref must be a printable string of at most 128 bytes")
			}
			ev.EvidenceRef = s
		}
	}
	if m.OccurredAt != "" {
		if v := lookup(obj, m.OccurredAt); v != nil {
			s, ok := v.(string)
			t, err := time.Parse(time.RFC3339Nano, s)
			if !ok || err != nil {
				return core.Event{}, invalid("occurred_at must be an RFC 3339 time")
			}
			ev.OccurredAt = t.UTC()
		}
	}
	return ev, nil
}

func (n *JSONMap) addField(fields map[string]string, name string, v any) error {
	if !fieldNameRe.MatchString(name) {
		return invalid("invalid field name")
	}
	s, ok := scalar(v)
	if !ok {
		return invalid("field %s must be a scalar", name)
	}
	if len(s) > n.limits.MaxFieldLen {
		return invalid("field %s too long", name)
	}
	if err := subject.CheckText(s); err != nil {
		return invalid("field %s: %v", name, err)
	}
	fields[name] = s
	if len(fields) > n.limits.MaxFields {
		return invalid("too many fields (max %d)", n.limits.MaxFields)
	}
	return nil
}

func scalar(v any) (string, bool) {
	switch t := v.(type) {
	case string:
		return t, true
	case json.Number:
		return t.String(), true
	case bool:
		if t {
			return "true", true
		}
		return "false", true
	}
	return "", false
}

func lookup(v any, path string) any {
	if path == "" {
		return nil
	}
	for _, part := range strings.Split(path, ".") {
		m, ok := v.(map[string]any)
		if !ok {
			return nil
		}
		v, ok = m[part]
		if !ok {
			return nil
		}
	}
	return v
}

// CheckShape streams through the JSON and rejects nesting deeper than
// maxDepth or more than maxTokens tokens, before anything is allocated for
// the full document.
func CheckShape(b []byte, maxDepth, maxTokens int) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	depth, tokens := 0, 0
	for {
		t, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return invalid("malformed JSON")
		}
		tokens++
		if tokens > maxTokens {
			return invalid("too many JSON tokens")
		}
		if d, ok := t.(json.Delim); ok {
			switch d {
			case '{', '[':
				depth++
				if depth > maxDepth {
					return invalid("JSON nested too deeply")
				}
			default:
				depth--
			}
		}
	}
	if tokens == 0 {
		return invalid("empty body")
	}
	return nil
}

func sortSubjects(s []core.Subject) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j].Kind < s[j-1].Kind; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}

func sortFields(f []core.Field) {
	for i := 1; i < len(f); i++ {
		for j := i; j > 0 && f[j].Name < f[j-1].Name; j-- {
			f[j], f[j-1] = f[j-1], f[j]
		}
	}
}
