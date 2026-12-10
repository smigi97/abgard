// Package auth verifies signed ingest requests and bearer tokens.
package auth

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/smigi97/abgard/internal/core"
)

// Header names for signed requests.
const (
	HeaderKeyID     = "AG-Key-Id"
	HeaderTimestamp = "AG-Timestamp"
	HeaderNonce     = "AG-Nonce"
	HeaderSignature = "AG-Signature"
)

// MinSecretLen is the minimum length of HMAC secrets and tokens, in bytes.
const MinSecretLen = 32

// ErrUnauthorized is returned for any authentication failure. Callers must
// not reveal which check failed.
var ErrUnauthorized = errors.New("unauthorized")

// SourceKey is one source's signing key.
type SourceKey struct {
	ID     string
	Source string
	Secret []byte
}

// Verifier checks HMAC-signed requests.
type Verifier struct {
	keys   map[string]SourceKey
	window time.Duration
	replay core.ReplayCache
	clock  core.Clock
}

// NewVerifier returns a verifier. window is the allowed clock difference.
func NewVerifier(keys []SourceKey, window time.Duration, replay core.ReplayCache, clk core.Clock) (*Verifier, error) {
	m := make(map[string]SourceKey, len(keys))
	for _, k := range keys {
		if len(k.Secret) < MinSecretLen {
			return nil, errors.New("source secret for key " + k.ID + " is shorter than 32 bytes")
		}
		if _, dup := m[k.ID]; dup {
			return nil, errors.New("duplicate key id " + k.ID)
		}
		m[k.ID] = k
	}
	if window <= 0 {
		return nil, errors.New("signature window must be positive")
	}
	return &Verifier{keys: m, window: window, replay: replay, clock: clk}, nil
}

// Sign computes the signature for a request. Exported for SDKs and tests.
func Sign(secret []byte, method, requestURI string, ts int64, nonce string, body []byte) string {
	sum := sha256.Sum256(body)
	m := hmac.New(sha256.New, secret)
	m.Write([]byte(method + "\n" + requestURI + "\n" + strconv.FormatInt(ts, 10) + "\n" + nonce + "\n" + hex.EncodeToString(sum[:])))
	return hex.EncodeToString(m.Sum(nil))
}

// Verify authenticates a signed request and returns the source's key.
// It returns ErrUnauthorized or an error wrapping core.ErrUnavailable when the
// replay cache cannot be reached (the request must then be refused).
func (v *Verifier) Verify(ctx context.Context, r *http.Request, body []byte) (SourceKey, error) {
	keyID := r.Header.Get(HeaderKeyID)
	tsStr := r.Header.Get(HeaderTimestamp)
	nonce := r.Header.Get(HeaderNonce)
	sigHex := r.Header.Get(HeaderSignature)
	key, ok := v.keys[keyID]
	if !ok || !validNonce(nonce) || len(sigHex) != 64 {
		return SourceKey{}, ErrUnauthorized
	}
	ts, err := strconv.ParseInt(tsStr, 10, 64)
	if err != nil {
		return SourceKey{}, ErrUnauthorized
	}
	now := v.clock.Now()
	t := time.Unix(ts, 0)
	if t.Before(now.Add(-v.window)) || t.After(now.Add(v.window)) {
		return SourceKey{}, ErrUnauthorized
	}
	got, err := hex.DecodeString(sigHex)
	if err != nil {
		return SourceKey{}, ErrUnauthorized
	}
	want, _ := hex.DecodeString(Sign(key.Secret, r.Method, r.URL.RequestURI(), ts, nonce, body))
	if !hmac.Equal(got, want) {
		return SourceKey{}, ErrUnauthorized
	}
	// Only remember nonces of valid signatures, so unauthenticated callers
	// cannot fill the replay cache.
	fresh, err := v.replay.Remember(ctx, key.ID, nonce, 2*v.window+time.Second)
	if err != nil {
		return SourceKey{}, errors.Join(core.ErrUnavailable, err)
	}
	if !fresh {
		return SourceKey{}, ErrUnauthorized
	}
	return key, nil
}

// validNonce accepts 16 to 128 URL-safe characters.
func validNonce(n string) bool {
	if len(n) < 16 || len(n) > 128 {
		return false
	}
	for i := 0; i < len(n); i++ {
		c := n[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}
