package engine

import (
	"math"
	"time"

	"github.com/smigi97/abgard/internal/core"
)

// Step is one rung of the ladder.
type Step struct {
	Action core.Action
	Score  float64
	TTL    time.Duration
}

// Policy is the scoring policy: exponential decay, a ladder of steps and
// TTL escalation on repeat offences.
type Policy struct {
	HalfLife         time.Duration
	Ladder           []Step // ascending score and action
	EscalationFactor float64
	OffenceWindow    time.Duration
	MaxTTL           time.Duration
}

// StepFor returns the strongest step whose score the given score reaches.
func (p Policy) StepFor(score float64) (Step, bool) {
	var best Step
	found := false
	for _, s := range p.Ladder {
		if score >= s.Score {
			best, found = s, true
		}
	}
	return best, found
}

// TTLFor returns the step's TTL escalated for the offence number (1-based),
// capped at MaxTTL.
func (p Policy) TTLFor(s Step, offence int) time.Duration {
	if offence < 1 {
		offence = 1
	}
	f := math.Pow(p.EscalationFactor, float64(offence-1))
	ttl := float64(s.TTL) * f
	if ttl > float64(p.MaxTTL) || math.IsInf(ttl, 0) || math.IsNaN(ttl) {
		return p.MaxTTL
	}
	return time.Duration(ttl)
}

// Decay returns score decayed over elapsed with the half-life.
func Decay(score float64, elapsed, halfLife time.Duration) float64 {
	if elapsed <= 0 {
		return score
	}
	return score * math.Exp2(-float64(elapsed)/float64(halfLife))
}

// ScoreTTL is how long a score must be kept until it decays below eps,
// capped at max.
func ScoreTTL(score float64, halfLife, max time.Duration) time.Duration {
	const eps = 0.01
	if score <= eps {
		return time.Second
	}
	d := time.Duration(math.Log2(score/eps) * float64(halfLife))
	if d > max || d <= 0 {
		return max
	}
	return d + time.Second
}
