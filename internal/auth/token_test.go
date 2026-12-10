package auth

import (
	"net/http/httptest"
	"testing"
)

func TestTokenSet(t *testing.T) {
	a, b := []byte("token-a-0123456789abcdef0123456789"), []byte("token-b-0123456789abcdef0123456789")
	ts, err := NewTokenSet([]string{"a", "b"}, [][]byte{a, b}, [][]string{{ScopeCheck}, {ScopeAdminRead, ScopeAdminWrite}})
	if err != nil {
		t.Fatal(err)
	}
	try := func(h, scope string) (string, bool) {
		r := httptest.NewRequest("GET", "/", nil)
		if h != "" {
			r.Header.Set("Authorization", h)
		}
		return ts.Authenticate(r, scope)
	}
	if n, ok := try("Bearer "+string(a), ScopeCheck); !ok || n != "a" {
		t.Fatal("valid check token refused")
	}
	if _, ok := try("Bearer "+string(a), ScopeAdminRead); ok {
		t.Fatal("check token got admin scope")
	}
	if _, ok := try("Basic "+string(a), ScopeCheck); ok {
		t.Fatal("non-bearer scheme accepted")
	}
	if _, ok := try("Bearer "+string(a)+"x", ScopeCheck); ok {
		t.Fatal("wrong token accepted")
	}
	if _, ok := try("", ScopeCheck); ok {
		t.Fatal("missing header accepted")
	}
	if _, err := NewTokenSet([]string{"s"}, [][]byte{[]byte("short")}, [][]string{{ScopeCheck}}); err == nil {
		t.Fatal("short token accepted")
	}
	if _, err := NewTokenSet([]string{"x", "y"}, [][]byte{a, a}, [][]string{{ScopeCheck}, {ScopeCheck}}); err == nil {
		t.Fatal("duplicate token secret accepted")
	}
	if _, err := NewTokenSet([]string{"x"}, [][]byte{a}, [][]string{{"root"}}); err == nil {
		t.Fatal("unknown scope accepted")
	}
}
