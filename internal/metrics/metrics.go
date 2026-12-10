// Package metrics is a minimal Prometheus text-format counter registry
// built on the standard library, to avoid a dependency for a simple format.
package metrics

import (
	"fmt"
	"io"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
)

// Registry holds counters and gauges.
type Registry struct {
	mu      sync.Mutex
	help    map[string]string
	kind    map[string]string
	values  map[string]*atomic.Int64 // full series name -> value
	gaugeFn map[string]func() int64
}

// New returns an empty registry.
func New() *Registry {
	return &Registry{help: map[string]string{}, kind: map[string]string{}, values: map[string]*atomic.Int64{}, gaugeFn: map[string]func() int64{}}
}

// Describe registers a metric family's help text and type ("counter" or "gauge").
func (r *Registry) Describe(name, typ, help string) {
	r.mu.Lock()
	r.help[name], r.kind[name] = help, typ
	r.mu.Unlock()
}

// Inc adds 1 to the series. labels are key, value pairs with fixed,
// non-user-controlled values only.
func (r *Registry) Inc(name string, labels ...string) { r.Add(name, 1, labels...) }

// Add adds n to the series.
func (r *Registry) Add(name string, n int64, labels ...string) {
	key := series(name, labels)
	r.mu.Lock()
	v, ok := r.values[key]
	if !ok {
		v = &atomic.Int64{}
		r.values[key] = v
	}
	r.mu.Unlock()
	v.Add(n)
}

// Gauge registers a function evaluated at scrape time.
func (r *Registry) Gauge(name string, fn func() int64) {
	r.mu.Lock()
	r.gaugeFn[name] = fn
	r.mu.Unlock()
}

// Get returns a series value (for tests).
func (r *Registry) Get(name string, labels ...string) int64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	if v, ok := r.values[series(name, labels)]; ok {
		return v.Load()
	}
	return 0
}

// Write renders the text exposition format.
func (r *Registry) Write(w io.Writer) error {
	r.mu.Lock()
	keys := make([]string, 0, len(r.values))
	for k := range r.values {
		keys = append(keys, k)
	}
	gauges := make([]string, 0, len(r.gaugeFn))
	for k := range r.gaugeFn {
		gauges = append(gauges, k)
	}
	r.mu.Unlock()
	sort.Strings(keys)
	sort.Strings(gauges)
	written := map[string]bool{}
	header := func(fam string) error {
		if written[fam] {
			return nil
		}
		written[fam] = true
		r.mu.Lock()
		h, t := r.help[fam], r.kind[fam]
		r.mu.Unlock()
		if t == "" {
			t = "untyped"
		}
		_, err := fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s %s\n", fam, h, fam, t)
		return err
	}
	for _, k := range keys {
		fam := k
		if i := strings.IndexByte(k, '{'); i >= 0 {
			fam = k[:i]
		}
		if err := header(fam); err != nil {
			return err
		}
		r.mu.Lock()
		v := r.values[k].Load()
		r.mu.Unlock()
		if _, err := fmt.Fprintf(w, "%s %d\n", k, v); err != nil {
			return err
		}
	}
	for _, g := range gauges {
		if err := header(g); err != nil {
			return err
		}
		r.mu.Lock()
		fn := r.gaugeFn[g]
		r.mu.Unlock()
		if _, err := fmt.Fprintf(w, "%s %d\n", g, fn()); err != nil {
			return err
		}
	}
	return nil
}

func series(name string, labels []string) string {
	if len(labels) == 0 {
		return name
	}
	var b strings.Builder
	b.WriteString(name)
	b.WriteByte('{')
	for i := 0; i+1 < len(labels); i += 2 {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(labels[i])
		b.WriteString(`="`)
		b.WriteString(escape(labels[i+1]))
		b.WriteByte('"')
	}
	b.WriteByte('}')
	return b.String()
}

func escape(s string) string {
	return strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`).Replace(s)
}
