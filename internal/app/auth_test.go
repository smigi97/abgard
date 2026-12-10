package app

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/smigi97/abgard/internal/config"
)

// authReq builds an nginx-style auth_request subrequest.
func (h *harness) authReq(peer, clientIP, token string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("GET", "/v1/auth", nil)
	r.RemoteAddr = peer
	if clientIP != "" {
		r.Header.Set("X-Abgard-Client-IP", clientIP)
	}
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	return h.api(r)
}

const nginxPeer = "10.0.0.2:41000" // inside trusted_proxies 10.0.0.0/8

func TestAuthRequestAnswers(t *testing.T) {
	h := newHarness(t, nil)
	for i := 0; i < 5; i++ {
		h.ingest("claim.rejected", map[string]string{"ip": "203.0.113.9"}, nil)
	}
	for i := 0; i < 3; i++ {
		h.ingest("claim.rejected", map[string]string{"ip": "203.0.113.10"}, nil)
	}
	cases := []struct {
		ip     string
		code   int
		action string
	}{
		{"203.0.113.9", 403, "block"},
		{"203.0.113.10", 403, "throttle"},
		{"198.51.100.1", 204, ""},
	}
	for _, c := range cases {
		w := h.authReq(nginxPeer, c.ip, testCheckToken)
		if w.Code != c.code || w.Header().Get("X-Abgard-Action") != c.action {
			t.Fatalf("%s: %d %q", c.ip, w.Code, w.Header().Get("X-Abgard-Action"))
		}
		if w.Body.Len() != 0 {
			t.Fatalf("%s: auth answers must have no body, got %q", c.ip, w.Body.String())
		}
	}
}

// [S5][T-10] Only a trusted proxy with the check token may name the client
// IP. Anything else gets 503 (fail open in nginx), never a block.
func TestAuthRequestRejectsUntrustedCallers(t *testing.T) {
	h := newHarness(t, nil)
	for i := 0; i < 5; i++ {
		h.ingest("claim.rejected", map[string]string{"ip": "203.0.113.9"}, nil)
	}
	for name, w := range map[string]*httptest.ResponseRecorder{
		"untrusted peer": h.authReq("192.0.2.50:5000", "203.0.113.9", testCheckToken),
		"missing token":  h.authReq(nginxPeer, "203.0.113.9", ""),
		"admin token":    h.authReq(nginxPeer, "203.0.113.9", testWriteToken),
		"missing ip":     h.authReq(nginxPeer, "", testCheckToken),
		"garbage ip":     h.authReq(nginxPeer, "not-an-ip", testCheckToken),
	} {
		if w.Code != http.StatusServiceUnavailable {
			t.Fatalf("%s: got %d, want 503", name, w.Code)
		}
	}
	if h.parts.Engine.Metrics().Get("abgard_auth_misconfigured_total") != 5 {
		t.Fatal("misconfiguration not counted")
	}
	// A spoofed X-Forwarded-For cannot redirect the lookup: the header
	// nginx sets is the only source.
	r := httptest.NewRequest("GET", "/v1/auth", nil)
	r.RemoteAddr = nginxPeer
	r.Header.Set("X-Abgard-Client-IP", "198.51.100.1")
	r.Header.Set("X-Forwarded-For", "203.0.113.9")
	r.Header.Set("Authorization", "Bearer "+testCheckToken)
	if w := h.api(r); w.Code != 204 {
		t.Fatalf("XFF influenced the auth answer: %d", w.Code)
	}
}

// [T-11] Cache outage and dry-run both answer 204.
func TestAuthRequestFailOpenAndDryRun(t *testing.T) {
	h := newHarness(t, func(c *config.Config) { c.Responders.AuthRequest.Enforce = false })
	for i := 0; i < 5; i++ {
		h.ingest("claim.rejected", map[string]string{"ip": "203.0.113.9"}, nil)
	}
	w := h.authReq(nginxPeer, "203.0.113.9", testCheckToken)
	if w.Code != 204 || w.Header().Get("X-Abgard-Would") != "block" {
		t.Fatalf("dry-run: %d %v", w.Code, w.Header())
	}
	h.cache.SetDown(true)
	if w := h.authReq(nginxPeer, "203.0.113.9", testCheckToken); w.Code != 204 {
		t.Fatalf("cache down: %d", w.Code)
	}
}

func TestDenyFileFromEngine(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "deny.conf")
	h := newHarness(t, func(c *config.Config) {
		c.Enforcers.DenyFile = config.DenyFile{Enabled: true, Enforce: true, Path: path, Interval: config.Duration(10e9), MaxEntries: 100}
	})
	for i := 0; i < 5; i++ {
		h.ingest("claim.rejected", map[string]string{"ip": "203.0.113.9", "wallet": "0x2222222222222222222222222222222222222222"}, nil)
	}
	for i := 0; i < 5; i++ {
		h.ingest("claim.rejected", map[string]string{"ip": "2001:db8:1:2::77"}, nil)
	}
	h.parts.SyncEnforcers(context.Background())
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	got := string(b)
	if !strings.Contains(got, "203.0.113.9 1;") || !strings.Contains(got, "2001:db8:1:2::/64 1;") || strings.Contains(got, "0x2222") {
		t.Fatalf("deny file:\n%s", got)
	}
	_ = h.parts.Engine.SetKillSwitch(context.Background(), true)
	h.parts.SyncEnforcers(context.Background())
	b, _ = os.ReadFile(path)
	if strings.Contains(string(b), "203.0.113.9") {
		t.Fatal("kill switch did not empty the deny file")
	}
}
