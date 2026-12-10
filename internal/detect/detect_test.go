package detect

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/smigi97/abgard/internal/clock"
	"github.com/smigi97/abgard/internal/core"
	"github.com/smigi97/abgard/internal/memstore"
)

func ev(fields map[string]string, subjects ...core.Subject) core.Event {
	e := core.Event{ID: "e1", Kind: "claim.rejected", Weight: 4, Subjects: subjects, ReceivedAt: time.Unix(1_800_000_000, 0)}
	for k, v := range fields {
		e.Fields = append(e.Fields, core.Field{Name: k, Value: v})
	}
	return e
}

var (
	proven  = core.Subject{Kind: "ip", Provenance: core.Proven}
	claimed = core.Subject{Kind: "wallet", Raw: "0x2222222222222222222222222222222222222222", Provenance: core.Claimed}
)

// The fabricated-value examples from the presale incident are matched by
// configuration, not by built-in rules.
func TestPattern(t *testing.T) {
	d, err := Build("pattern", "fab", json.RawMessage(`{"fields":["tx_hash"],"subject_kinds":["wallet"],"weight":3,
		"regex":["(?i)^0x(dead|beef)"],"in_set":["0x000000000000000000000000000000000000dEaD"],"repeat_frac":0.6,"min_entropy":2.5}`))
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name   string
		fields map[string]string
		subj   []core.Subject
		hit    bool
	}{
		{"deadbeef hash", map[string]string{"tx_hash": "0xdeadbeef01"}, []core.Subject{proven}, true},
		{"repeated wallet", nil, []core.Subject{proven, claimed}, true},
		{"burn address in set", map[string]string{"tx_hash": "0x000000000000000000000000000000000000DEAD"}, []core.Subject{proven}, true},
		{"normal hash", map[string]string{"tx_hash": "0x8f3a1c9b2e7d4056af13c8e9b2d7f6a1"}, []core.Subject{proven}, false},
		{"hit but no proven sender", map[string]string{"tx_hash": "0xdeadbeef01"}, []core.Subject{claimed}, false},
		{"other field ignored", map[string]string{"note": "0xdeadbeef"}, []core.Subject{proven}, false},
	}
	for _, c := range cases {
		sigs, err := d.Detect(context.Background(), ev(c.fields, c.subj...), nil)
		if err != nil {
			t.Fatal(err)
		}
		if (len(sigs) > 0) != c.hit {
			t.Errorf("%s: signals %v", c.name, sigs)
		}
		for _, s := range sigs {
			if s.Subject.Provenance != core.Proven {
				t.Errorf("%s: signal on a claimed subject", c.name)
			}
		}
	}
}

func TestVelocityAndThreshold(t *testing.T) {
	cache := memstore.NewCache(clock.NewFake(time.Unix(1_800_000_000, 0)))
	v, err := Build("velocity", "v", json.RawMessage(`{"kinds":["claim.rejected"],"window":"1m","limit":3,"weight":5}`))
	if err != nil {
		t.Fatal(err)
	}
	var fired int
	for i := 0; i < 5; i++ {
		s, _ := v.Detect(context.Background(), ev(nil, proven), cache)
		fired += len(s)
	}
	if fired != 3 { // events 3, 4 and 5
		t.Fatalf("velocity fired %d times", fired)
	}
	th, err := Build("threshold", "t", json.RawMessage(`{"kinds":["claim.rejected"],"window":"1m","count":1,"subject_kinds":["ip"]}`))
	if err != nil {
		t.Fatal(err)
	}
	s, _ := th.Detect(context.Background(), ev(nil, proven, claimed), cache)
	if len(s) != 1 || s[0].Subject.Kind != "ip" || s[0].Weight != 4 {
		t.Fatalf("threshold signals %+v", s)
	}
}

func TestBadConfigsRejected(t *testing.T) {
	for typ, cfg := range map[string]string{
		"velocity":  `{"kinds":["x"],"window":"1m","limit":0,"weight":1}`,
		"threshold": `{"kinds":[],"window":"1m","count":1}`,
		"pattern":   `{"fields":["x"],"weight":1}`,
		"nope":      `{}`,
	} {
		if _, err := Build(typ, "n", json.RawMessage(cfg)); err == nil {
			t.Errorf("%s accepted %s", typ, cfg)
		}
	}
	if _, err := Build("velocity", "n", json.RawMessage(`{"kinds":["x"],"window":"1m","limit":1,"weight":1,"typo":1}`)); err == nil {
		t.Error("unknown field accepted")
	}
}
