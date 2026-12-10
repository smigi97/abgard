// Package ratelimit is a bounded, in-process token-bucket limiter keyed by
// string. It works without Redis, so limits hold during a Redis outage.
package ratelimit

import (
	"sync"
	"time"
)

// Limiter holds one bucket per key, up to maxKeys buckets.
type Limiter struct {
	mu      sync.Mutex
	rate    float64 // tokens per second
	burst   float64
	maxKeys int
	buckets map[string]*bucket
	now     func() time.Time
}

type bucket struct {
	tokens float64
	last   time.Time
}

// New returns a limiter. now may be nil for the system clock.
func New(ratePerSec float64, burst, maxKeys int, now func() time.Time) *Limiter {
	if now == nil {
		now = time.Now
	}
	return &Limiter{rate: ratePerSec, burst: float64(burst), maxKeys: maxKeys, buckets: map[string]*bucket{}, now: now}
}

// Allow takes one token for key. When the table is full, idle buckets are
// dropped; if it is still full, the request is refused (fail closed for an
// abuse-prone caller, which only affects ingest and admin, never checks).
func (l *Limiter) Allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	b, ok := l.buckets[key]
	if !ok {
		if len(l.buckets) >= l.maxKeys {
			l.evict(now)
			if len(l.buckets) >= l.maxKeys {
				return false
			}
		}
		b = &bucket{tokens: l.burst, last: now}
		l.buckets[key] = b
	}
	b.tokens += now.Sub(b.last).Seconds() * l.rate
	if b.tokens > l.burst {
		b.tokens = l.burst
	}
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// evict drops buckets that have refilled completely.
func (l *Limiter) evict(now time.Time) {
	for k, b := range l.buckets {
		if b.tokens+now.Sub(b.last).Seconds()*l.rate >= l.burst {
			delete(l.buckets, k)
		}
	}
}
