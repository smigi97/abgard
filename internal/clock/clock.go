// Package clock provides the system clock and a fake clock for tests.
package clock

import (
	"sync"
	"time"
)

// System is the real clock, in UTC.
type System struct{}

func (System) Now() time.Time { return time.Now().UTC() }

// Fake is a manually advanced clock, safe for concurrent use.
type Fake struct {
	mu sync.Mutex
	t  time.Time
}

// NewFake returns a fake clock set to t.
func NewFake(t time.Time) *Fake { return &Fake{t: t.UTC()} }

func (f *Fake) Now() time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.t
}

// Advance moves the clock forward by d.
func (f *Fake) Advance(d time.Duration) {
	f.mu.Lock()
	f.t = f.t.Add(d)
	f.mu.Unlock()
}

// Set moves the clock to t if t is later; it never goes backwards.
func (f *Fake) Set(t time.Time) {
	f.mu.Lock()
	if t.After(f.t) {
		f.t = t.UTC()
	}
	f.mu.Unlock()
}
