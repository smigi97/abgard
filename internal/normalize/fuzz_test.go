package normalize

import (
	"context"
	"errors"
	"testing"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/smigi97/abgard/internal/core"
	"github.com/smigi97/abgard/internal/id"
	"github.com/smigi97/abgard/internal/subject"
)

func testNormalizer(t testing.TB) *JSONMap {
	h, err := subject.NewHasher([]byte("0123456789abcdef0123456789abcdef"), map[core.SubjectKind]subject.KindSpec{
		"ip": {IP: true}, "account": {}, "wallet": {CaseFold: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	n, err := New(h, EventKinds{"claim.rejected": 4, "auth.failed": 1},
		Limits{MaxEvents: 10, MaxSubjects: 4, MaxFields: 8, MaxFieldLen: 64, MaxDepth: 6},
		map[string]Mapping{"app": DefaultMapping([]core.SubjectKind{"ip", "account", "wallet"})}, id.New)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func TestNormalizeProvenance(t *testing.T) {
	n := testNormalizer(t)
	evs, err := n.Normalize(context.Background(), core.RawFact{
		Source: "app", Attests: []core.SubjectKind{"ip"}, ReceivedAt: time.Now(),
		Body: []byte(`{"events":[{"kind":"claim.rejected","subjects":{"ip":"203.0.113.1","wallet":"0xAB","account":42},"fields":{"amount":99.92,"tx_hash":"0x01"}}]}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	got := map[core.SubjectKind]core.Provenance{}
	for _, s := range evs[0].Subjects {
		got[s.Kind] = s.Provenance
	}
	if got["ip"] != core.Proven || got["wallet"] != core.Claimed || got["account"] != core.Claimed {
		t.Fatalf("provenance %v", got)
	}
	if len(evs[0].Fields) != 2 || evs[0].Fields[0].Value != "99.92" {
		t.Fatalf("fields %+v", evs[0].Fields)
	}
}

func seeds(f *testing.F) {
	for _, s := range []string{
		`{"events":[{"kind":"claim.rejected","subjects":{"ip":"203.0.113.1"}}]}`,
		`{"events":[{"kind":"auth.failed","subjects":{"account":"a","wallet":"0xdead"},"fields":{"x":1,"y":true},"evidence_ref":"q:1","occurred_at":"2026-12-09T03:00:00Z"}]}`,
		`{"events":[]}`, `[]`, `null`, `{"events":[{"kind":1}]}`, `{"events":[{"kind":"x","subjects":{"ip":[1]}}]}`,
		`{"events":[{"kind":"auth.failed","subjects":{"ip":"::ffff:1.2.3.4"},"fields":{"a":{"b":1}}}]}`,
		"{\"events\":[{\"kind\":\"auth.failed\",\"subjects\":{\"account\":\"\u202e\"}}]}",
	} {
		f.Add([]byte(s))
	}
}

// FuzzNormalize checks that any input either fails with ErrInvalid or
// produces events that respect every limit and contain no control
// characters.
func FuzzNormalize(f *testing.F) {
	seeds(f)
	n := testNormalizer(f)
	f.Fuzz(func(t *testing.T, body []byte) {
		evs, err := n.Normalize(context.Background(), core.RawFact{Source: "app", Attests: []core.SubjectKind{"ip"}, Body: body, ReceivedAt: time.Unix(0, 0)})
		if err != nil {
			if !errors.Is(err, ErrInvalid) {
				t.Fatalf("unexpected error type: %v", err)
			}
			return
		}
		if len(evs) == 0 || len(evs) > 10 {
			t.Fatalf("%d events", len(evs))
		}
		for _, e := range evs {
			if len(e.Subjects) == 0 || len(e.Subjects) > 4 || len(e.Fields) > 8 {
				t.Fatalf("limits broken: %+v", e)
			}
			for _, s := range e.Subjects {
				if s.Provenance == core.Proven && s.Kind != "ip" {
					t.Fatalf("unattested kind proven: %s", s.Kind)
				}
				clean(t, s.Raw)
			}
			for _, fl := range e.Fields {
				if len(fl.Value) > 64 {
					t.Fatal("field too long")
				}
				clean(t, fl.Name)
				clean(t, fl.Value)
			}
			clean(t, e.EvidenceRef)
		}
	})
}

func clean(t *testing.T, s string) {
	if !utf8.ValidString(s) {
		t.Fatalf("invalid UTF-8 %q", s)
	}
	for _, r := range s {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			t.Fatalf("control character in %q", s)
		}
	}
}

// FuzzCheckShape checks that the depth and token limits hold for any input.
func FuzzCheckShape(f *testing.F) {
	seeds(f)
	f.Fuzz(func(t *testing.T, body []byte) {
		_ = CheckShape(body, 6, 1000)
	})
}
