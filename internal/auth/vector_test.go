package auth

import "testing"

// SignVector is the cross-language test vector. SDKs and docs/protocol.md
// must produce exactly this signature for these inputs.
var SignVector = struct {
	Secret, Method, URI, Nonce, Body, Want string
	TS                                     int64
}{
	Secret: "test-secret-0123456789abcdef0123456789",
	Method: "POST",
	URI:    "/v1/events",
	TS:     1765400000,
	Nonce:  "n0nce-0123456789abcd",
	Body:   `{"events":[{"kind":"claim.rejected","subjects":{"ip":"203.0.113.7"}}]}`,
	Want:   "a10de52e97a926d87462f9f06a46d282b10b270642f5b12b88a87d72d19e7c48",
}

func TestSignVector(t *testing.T) {
	v := SignVector
	got := Sign([]byte(v.Secret), v.Method, v.URI, v.TS, v.Nonce, []byte(v.Body))
	if v.Want == "" {
		t.Fatalf("vector signature: %s", got)
	}
	if got != v.Want {
		t.Fatalf("signature changed: %s != %s", got, v.Want)
	}
}
