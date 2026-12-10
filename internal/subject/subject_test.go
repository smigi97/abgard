package subject

import (
	"testing"

	"github.com/smigi97/abgard/internal/core"
)

func newTestHasher(t *testing.T) *Hasher {
	t.Helper()
	h, err := NewHasher([]byte("0123456789abcdef0123456789abcdef"), map[core.SubjectKind]KindSpec{
		"ip": {IP: true}, "email": {CaseFold: true}, "account": {MaxLen: 8},
	})
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func TestNormalize(t *testing.T) {
	h := newTestHasher(t)
	cases := []struct {
		kind, in, want string
		ok             bool
	}{
		{"ip", "203.0.113.7", "203.0.113.7", true},
		{"ip", " ::ffff:203.0.113.7 ", "203.0.113.7", true},
		{"ip", "2001:db8:1:2:3:4:5:6", "2001:db8:1:2::/64", true},
		{"ip", "2001:db8:1:2:ffff::1", "2001:db8:1:2::/64", true},
		{"ip", "fe80::1%eth0", "", false},
		{"ip", "999.1.1.1", "", false},
		{"email", " Victim@Example.COM ", "victim@example.com", true},
		{"account", "123456789", "", false},
		{"account", "a\tb", "", false},
		{"account", "", "", false},
		{"unknown", "x", "", false},
	}
	for _, c := range cases {
		got, err := h.Normalize(core.SubjectKind(c.kind), c.in)
		if (err == nil) != c.ok || got != c.want {
			t.Errorf("%s %q: got %q, %v", c.kind, c.in, got, err)
		}
	}
}

// IPv6 hosts in the same /64 share one subject.
func TestIPv6Aggregation(t *testing.T) {
	h := newTestHasher(t)
	a, _ := h.Make("ip", "2001:db8:1:2::1", core.Proven)
	b, _ := h.Make("ip", "2001:db8:1:2:dead:beef:0:1", core.Proven)
	c, _ := h.Make("ip", "2001:db8:1:3::1", core.Proven)
	if a.Hash != b.Hash || a.Hash == c.Hash {
		t.Fatal("IPv6 /64 aggregation is wrong")
	}
}

func TestHashIsKeyedAndKindSeparated(t *testing.T) {
	h := newTestHasher(t)
	h2, _ := NewHasher([]byte("another-pepper-0123456789abcdef!!"), map[core.SubjectKind]KindSpec{"account": {}})
	if h.Hash("account", "x") == h2.Hash("account", "x") {
		t.Fatal("hash does not depend on the pepper")
	}
	if h.Hash("account", "x") == h.Hash("email", "x") {
		t.Fatal("hash does not depend on the kind")
	}
	if _, err := NewHasher([]byte("short"), nil); err == nil {
		t.Fatal("short pepper accepted")
	}
}
