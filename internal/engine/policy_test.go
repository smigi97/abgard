package engine

import (
	"math"
	"testing"
	"time"

	"github.com/smigi97/abgard/internal/core"
)

func TestPolicy(t *testing.T) {
	p := Policy{
		HalfLife: 30 * time.Minute, EscalationFactor: 2, MaxTTL: 6 * time.Hour,
		Ladder: []Step{{core.ActionWatch, 5, 10 * time.Minute}, {core.ActionThrottle, 10, 15 * time.Minute}, {core.ActionBlock, 20, time.Hour}},
	}
	if _, ok := p.StepFor(4.9); ok {
		t.Fatal("below ladder")
	}
	if s, _ := p.StepFor(12); s.Action != core.ActionThrottle {
		t.Fatal(s)
	}
	if s, _ := p.StepFor(1e9); s.Action != core.ActionBlock {
		t.Fatal(s)
	}
	block := p.Ladder[2]
	for offence, want := range map[int]time.Duration{0: time.Hour, 1: time.Hour, 2: 2 * time.Hour, 3: 4 * time.Hour, 4: 6 * time.Hour, 1000: 6 * time.Hour} {
		if got := p.TTLFor(block, offence); got != want {
			t.Errorf("offence %d: %s, want %s", offence, got, want)
		}
	}
	if d := Decay(8, 30*time.Minute, 30*time.Minute); math.Abs(d-4) > 1e-9 {
		t.Fatal(d)
	}
	if d := Decay(8, -time.Hour, 30*time.Minute); d != 8 {
		t.Fatal("negative elapsed changed the score")
	}
	if ttl := ScoreTTL(1e12, time.Hour, 24*time.Hour); ttl != 24*time.Hour {
		t.Fatal(ttl)
	}
}
