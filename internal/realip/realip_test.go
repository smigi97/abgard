package realip

import (
	"net/http/httptest"
	"net/netip"
	"testing"
)

// [T-9] Forwarding headers are only trusted from configured proxies.
func TestClientIP(t *testing.T) {
	r := New([]netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("fd00::/8")})
	cases := []struct {
		name, peer, xff, want string
	}{
		{"untrusted peer ignores spoofed XFF", "203.0.113.7:1234", "198.51.100.1", "203.0.113.7"},
		{"trusted proxy, one client", "10.0.0.2:80", "198.51.100.1", "198.51.100.1"},
		{"client prepends a spoofed hop", "10.0.0.2:80", "1.2.3.4, 198.51.100.1", "198.51.100.1"},
		{"chain of trusted proxies", "10.0.0.2:80", "198.51.100.1, 10.0.0.9, 10.0.0.5", "198.51.100.1"},
		{"trusted proxy, no XFF", "10.0.0.2:80", "", "10.0.0.2"},
		{"malformed hop stops the walk", "10.0.0.2:80", "198.51.100.1, garbage", "10.0.0.2"},
		{"IPv6 peer untrusted", "[2001:db8::1]:443", "198.51.100.1", "2001:db8::1"},
		{"IPv4-mapped peer", "[::ffff:10.0.0.2]:80", "198.51.100.9", "198.51.100.9"},
		{"zone in hop rejected", "10.0.0.2:80", "fe80::1%eth0", "10.0.0.2"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			req := httptest.NewRequest("GET", "/", nil)
			req.RemoteAddr = c.peer
			if c.xff != "" {
				req.Header.Set("X-Forwarded-For", c.xff)
			}
			got, ok := r.ClientIP(req)
			if !ok || got.String() != c.want {
				t.Fatalf("got %v %v, want %s", got, ok, c.want)
			}
		})
	}
}

func TestTrustedHeaderIP(t *testing.T) {
	r := New([]netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")})
	req := httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "203.0.113.7:1234"
	req.Header.Set("X-Abgard-Client-IP", "198.51.100.1")
	if _, ok := r.TrustedHeaderIP(req, "X-Abgard-Client-IP"); ok {
		t.Fatal("header accepted from an untrusted peer")
	}
	req.RemoteAddr = "10.1.1.1:80"
	if a, ok := r.TrustedHeaderIP(req, "X-Abgard-Client-IP"); !ok || a.String() != "198.51.100.1" {
		t.Fatalf("trusted peer: %v %v", a, ok)
	}
	req.Header.Add("X-Abgard-Client-IP", "198.51.100.2")
	if _, ok := r.TrustedHeaderIP(req, "X-Abgard-Client-IP"); ok {
		t.Fatal("duplicate header accepted")
	}
}
