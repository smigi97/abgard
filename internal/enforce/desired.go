// Package enforce holds what all push-style enforcers share: which active
// decisions may leave abgard as IP blocks.
package enforce

import (
	"net/netip"
	"sort"
	"time"

	"github.com/smigi97/abgard/internal/core"
)

// DesiredIPBlocks returns the canonical addresses and prefixes that must be
// blocked: active, enforced, proven `block` decisions of the given kinds,
// newest first up to max, sorted. With killed it is empty. Values are
// re-parsed, so nothing but an IP or prefix can leave abgard, and prefixes
// wider than IPv4 /24 or IPv6 /48 are never pushed.
func DesiredIPBlocks(active []core.Decision, now time.Time, killed bool, max int, kinds []core.SubjectKind) []string {
	if killed {
		return nil
	}
	if len(kinds) == 0 {
		kinds = []core.SubjectKind{"ip"}
	}
	allowed := map[core.SubjectKind]bool{}
	for _, k := range kinds {
		allowed[k] = true
	}
	ds := append([]core.Decision(nil), active...)
	sort.SliceStable(ds, func(i, j int) bool { return ds[i].CreatedAt.After(ds[j].CreatedAt) })
	set := map[string]bool{}
	for _, d := range ds {
		if len(set) >= max {
			break
		}
		if !allowed[d.Subject.Kind] || d.Subject.Provenance != core.Proven || d.Action != core.ActionBlock ||
			d.Mode != core.ModeEnforce || !d.Active(now) || d.Subject.Raw == "" {
			continue
		}
		if v, ok := Canonical(d.Subject.Raw); ok {
			set[v] = true
		}
	}
	out := make([]string, 0, len(set))
	for v := range set {
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}

// Canonical parses an address or prefix and returns its canonical text, or
// false if it is invalid or too wide.
func Canonical(raw string) (string, bool) {
	if p, err := netip.ParsePrefix(raw); err == nil {
		p = p.Masked()
		if p.Addr().Is4() && p.Bits() < 24 || p.Addr().Is6() && p.Bits() < 48 {
			return "", false
		}
		if p.Bits() == p.Addr().BitLen() {
			return p.Addr().String(), true
		}
		return p.String(), true
	}
	a, err := netip.ParseAddr(raw)
	if err != nil || a.Zone() != "" {
		return "", false
	}
	return a.Unmap().String(), true
}
