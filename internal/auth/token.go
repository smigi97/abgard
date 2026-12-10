package auth

import (
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"net/http"
	"strings"
)

// Scope names.
const (
	ScopeCheck      = "check"
	ScopeAdminRead  = "admin:read"
	ScopeAdminWrite = "admin:write"
)

// ValidScope reports whether s is a known scope.
func ValidScope(s string) bool {
	return s == ScopeCheck || s == ScopeAdminRead || s == ScopeAdminWrite
}

// Token is a named bearer token with scopes. Only its digest is kept.
type Token struct {
	Name   string
	Scopes []string
	digest [32]byte
}

// TokenSet authenticates bearer tokens.
type TokenSet struct {
	tokens []Token
}

// NewTokenSet builds a token set from secrets. Secrets are hashed and dropped.
func NewTokenSet(names []string, secrets [][]byte, scopes [][]string) (*TokenSet, error) {
	if len(names) != len(secrets) || len(names) != len(scopes) {
		return nil, errors.New("token lists differ in length")
	}
	ts := &TokenSet{}
	seen := map[[32]byte]bool{}
	for i, n := range names {
		if len(secrets[i]) < MinSecretLen {
			return nil, errors.New("token " + n + " is shorter than 32 bytes")
		}
		for _, s := range scopes[i] {
			if !ValidScope(s) {
				return nil, errors.New("token " + n + " has unknown scope " + s)
			}
		}
		d := sha256.Sum256(secrets[i])
		if seen[d] {
			return nil, errors.New("two tokens share the same secret")
		}
		seen[d] = true
		ts.tokens = append(ts.tokens, Token{Name: n, Scopes: append([]string(nil), scopes[i]...), digest: d})
	}
	return ts, nil
}

// Lookup authenticates a raw token (for the dashboard login form) and
// returns its name and scopes.
func (t *TokenSet) Lookup(raw string) (string, []string, bool) {
	if len(raw) < MinSecretLen || len(raw) > 1024 {
		return "", nil, false
	}
	d := sha256.Sum256([]byte(raw))
	var match *Token
	for i := range t.tokens {
		if subtle.ConstantTimeCompare(d[:], t.tokens[i].digest[:]) == 1 {
			match = &t.tokens[i]
		}
	}
	if match == nil {
		return "", nil, false
	}
	return match.Name, append([]string(nil), match.Scopes...), true
}

// Authenticate returns the token name if the request carries a bearer token
// that has scope.
func (t *TokenSet) Authenticate(r *http.Request, scope string) (string, bool) {
	h := r.Header.Get("Authorization")
	const prefix = "Bearer "
	if len(h) <= len(prefix) || !strings.EqualFold(h[:len(prefix)], prefix) {
		return "", false
	}
	d := sha256.Sum256([]byte(strings.TrimSpace(h[len(prefix):])))
	var match *Token
	// Compare against every token so timing does not depend on position.
	for i := range t.tokens {
		if subtle.ConstantTimeCompare(d[:], t.tokens[i].digest[:]) == 1 {
			match = &t.tokens[i]
		}
	}
	if match == nil {
		return "", false
	}
	for _, s := range match.Scopes {
		if s == scope {
			return match.Name, true
		}
	}
	return "", false
}
