// Package realip resolves the client IP of an HTTP request, trusting
// forwarding headers only from configured proxy ranges.
package realip

import (
	"net"
	"net/http"
	"net/netip"
	"strings"
)

// Resolver resolves client addresses.
type Resolver struct {
	trusted []netip.Prefix
}

// New returns a resolver trusting the given prefixes.
func New(trusted []netip.Prefix) *Resolver {
	t := make([]netip.Prefix, len(trusted))
	for i, p := range trusted {
		t[i] = p.Masked()
	}
	return &Resolver{trusted: t}
}

// Trusted reports whether a is inside a trusted proxy range.
func (r *Resolver) Trusted(a netip.Addr) bool {
	a = a.Unmap()
	for _, p := range r.trusted {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// Peer returns the TCP peer address of the request.
func Peer(req *http.Request) (netip.Addr, bool) {
	ap, err := netip.ParseAddrPort(req.RemoteAddr)
	if err == nil {
		return ap.Addr().Unmap(), true
	}
	host, _, err := net.SplitHostPort(req.RemoteAddr)
	if err != nil {
		host = req.RemoteAddr
	}
	a, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}, false
	}
	return a.Unmap(), true
}

// ClientIP returns the client address. If the peer is not trusted, the peer
// is the client and headers are ignored. If it is trusted, X-Forwarded-For is
// walked from right to left, skipping trusted hops; the first untrusted entry
// is the client. Malformed entries stop the walk at the last trusted hop.
func (r *Resolver) ClientIP(req *http.Request) (netip.Addr, bool) {
	peer, ok := Peer(req)
	if !ok {
		return netip.Addr{}, false
	}
	if !r.Trusted(peer) {
		return peer, true
	}
	hops := forwardedHops(req.Header.Values("X-Forwarded-For"))
	client := peer
	for i := len(hops) - 1; i >= 0; i-- {
		a, err := netip.ParseAddr(hops[i])
		if err != nil || a.Zone() != "" {
			return client, true
		}
		a = a.Unmap()
		client = a
		if !r.Trusted(a) {
			return a, true
		}
	}
	return client, true
}

// TrustedHeaderIP returns the address in header h only when the peer is a
// trusted proxy (for example nginx setting X-Abgard-Client-IP from $remote_addr).
func (r *Resolver) TrustedHeaderIP(req *http.Request, h string) (netip.Addr, bool) {
	peer, ok := Peer(req)
	if !ok || !r.Trusted(peer) {
		return netip.Addr{}, false
	}
	vals := req.Header.Values(h)
	if len(vals) != 1 {
		return netip.Addr{}, false
	}
	a, err := netip.ParseAddr(strings.TrimSpace(vals[0]))
	if err != nil || a.Zone() != "" {
		return netip.Addr{}, false
	}
	return a.Unmap(), true
}

func forwardedHops(values []string) []string {
	var hops []string
	for _, v := range values {
		for _, part := range strings.Split(v, ",") {
			hops = append(hops, strings.TrimSpace(part))
		}
	}
	return hops
}
