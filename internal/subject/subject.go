// Package subject normalizes identifier values and hashes them with a keyed HMAC.
package subject

import (
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/smigi97/abgard/internal/core"
)

// MinPepperLen is the minimum pepper length in bytes.
const MinPepperLen = 32

// KindSpec describes how values of one subject kind are normalized.
type KindSpec struct {
	IP       bool // parse as an IP address; IPv6 is aggregated to /64
	CaseFold bool // lower-case the value (emails, hex wallets)
	MaxLen   int  // maximum length in bytes, default 256
}

// Hasher normalizes and hashes subject values.
type Hasher struct {
	pepper []byte
	kinds  map[core.SubjectKind]KindSpec
}

// NewHasher returns a hasher. The pepper must be at least MinPepperLen bytes.
func NewHasher(pepper []byte, kinds map[core.SubjectKind]KindSpec) (*Hasher, error) {
	if len(pepper) < MinPepperLen {
		return nil, fmt.Errorf("subject pepper must be at least %d bytes", MinPepperLen)
	}
	p := make([]byte, len(pepper))
	copy(p, pepper)
	k := make(map[core.SubjectKind]KindSpec, len(kinds))
	for name, spec := range kinds {
		if spec.MaxLen <= 0 {
			spec.MaxLen = 256
		}
		k[name] = spec
	}
	return &Hasher{pepper: p, kinds: k}, nil
}

// Known reports whether kind is configured.
func (h *Hasher) Known(kind core.SubjectKind) bool {
	_, ok := h.kinds[kind]
	return ok
}

// Spec returns the kind's spec.
func (h *Hasher) Spec(kind core.SubjectKind) (KindSpec, bool) {
	s, ok := h.kinds[kind]
	return s, ok
}

// ErrUnknownKind is returned for kinds not declared in config.
var ErrUnknownKind = errors.New("unknown subject kind")

// Normalize returns the canonical form of raw for kind.
func (h *Hasher) Normalize(kind core.SubjectKind, raw string) (string, error) {
	spec, ok := h.kinds[kind]
	if !ok {
		return "", ErrUnknownKind
	}
	if spec.IP {
		return NormalizeIP(raw)
	}
	v := strings.TrimSpace(raw)
	if v == "" {
		return "", errors.New("empty subject value")
	}
	if len(v) > spec.MaxLen {
		return "", errors.New("subject value too long")
	}
	if err := CheckText(v); err != nil {
		return "", err
	}
	if spec.CaseFold {
		v = strings.ToLower(v)
	}
	return v, nil
}

// NormalizeIP parses an IP address. IPv4-mapped IPv6 becomes IPv4. IPv6 is
// aggregated to its /64 prefix, because a single host usually controls a /64.
func NormalizeIP(raw string) (string, error) {
	a, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil {
		return "", errors.New("invalid IP address")
	}
	if a.Zone() != "" {
		return "", errors.New("IP address with zone not accepted")
	}
	a = a.Unmap()
	if a.Is4() {
		return a.String(), nil
	}
	p, err := a.Prefix(64)
	if err != nil {
		return "", errors.New("invalid IPv6 address")
	}
	return p.String(), nil
}

// CheckText rejects invalid UTF-8 and control or format characters, which
// could inject into logs, terminals or HTML.
func CheckText(v string) error {
	if !utf8.ValidString(v) {
		return errors.New("invalid UTF-8")
	}
	for _, r := range v {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return errors.New("control characters not allowed")
		}
	}
	return nil
}

// Hash returns HMAC-SHA256(pepper, kind || 0x00 || normalized).
func (h *Hasher) Hash(kind core.SubjectKind, normalized string) core.Hash {
	m := hmac.New(sha256.New, h.pepper)
	m.Write([]byte(kind))
	m.Write([]byte{0})
	m.Write([]byte(normalized))
	var out core.Hash
	copy(out[:], m.Sum(nil))
	return out
}

// Make normalizes and hashes raw into a Subject.
func (h *Hasher) Make(kind core.SubjectKind, raw string, p core.Provenance) (core.Subject, error) {
	n, err := h.Normalize(kind, raw)
	if err != nil {
		return core.Subject{}, err
	}
	return core.Subject{Kind: kind, Hash: h.Hash(kind, n), Raw: n, Provenance: p}, nil
}
