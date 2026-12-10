package app

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/smigi97/abgard/internal/core"
)

type uiClient struct {
	h      *harness
	cookie *http.Cookie
}

func (u *uiClient) do(method, path string, form url.Values, hdr map[string]string) *httptest.ResponseRecorder {
	var body *strings.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	} else {
		body = strings.NewReader("")
	}
	r := httptest.NewRequest(method, path, body)
	r.RemoteAddr = "127.0.0.1:50001"
	if form != nil {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	if u.cookie != nil {
		r.AddCookie(u.cookie)
	}
	w := httptest.NewRecorder()
	u.h.parts.Admin.ServeHTTP(w, r)
	return w
}

func (u *uiClient) login(token string) *httptest.ResponseRecorder {
	w := u.do("POST", "/ui/login", url.Values{"token": {token}}, nil)
	for _, c := range w.Result().Cookies() {
		if c.Name == "abgard_session" {
			u.cookie = c
		}
	}
	return w
}

var csrfRe = regexp.MustCompile(`name="csrf" value="([0-9a-f]{64})"`)

func (u *uiClient) csrf(t *testing.T) string {
	w := u.do("GET", "/ui/", nil, nil)
	m := csrfRe.FindStringSubmatch(w.Body.String())
	if m == nil {
		t.Fatalf("no csrf token on the page: %d", w.Code)
	}
	return m[1]
}

func TestDashboardLoginAndSession(t *testing.T) {
	h := newHarness(t, nil)
	u := &uiClient{h: h}
	if w := u.do("GET", "/ui/", nil, nil); w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/ui/login" {
		t.Fatalf("no session: %d %s", w.Code, w.Header().Get("Location"))
	}
	if w := u.login(testCheckToken); u.cookie != nil || !strings.Contains(w.Header().Get("Location"), "e=1") {
		t.Fatal("check-only token got a dashboard session")
	}
	u.login(testReadToken)
	c := u.cookie
	if c == nil || !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteStrictMode || c.Path != "/ui" || len(c.Value) != 64 {
		t.Fatalf("session cookie %+v", c)
	}
	w := u.do("GET", "/ui/", nil, nil)
	if w.Code != 200 {
		t.Fatalf("overview: %d", w.Code)
	}
	csp := w.Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, "default-src 'none'") || strings.Contains(csp, "script-src") || w.Header().Get("X-Frame-Options") != "DENY" {
		t.Fatalf("security headers: %v", w.Header())
	}
	// Idle timeout.
	h.clock.Advance(31 * time.Minute)
	if w := u.do("GET", "/ui/", nil, nil); w.Code != http.StatusSeeOther {
		t.Fatalf("idle session still valid: %d", w.Code)
	}
	if h.store.AuditCount() < 2 {
		t.Fatal("login and page view not audited")
	}
}

// [S7][T-19] Actions need the write scope, the session's CSRF token and a
// same-origin request; each action is audited.
func TestDashboardActionsAndCSRF(t *testing.T) {
	h := newHarness(t, nil)
	for i := 0; i < 5; i++ {
		h.ingest("claim.rejected", map[string]string{"ip": "203.0.113.9"}, nil)
	}
	var blockID string
	for _, d := range h.store.AllDecisions() {
		if d.Action == core.ActionBlock {
			blockID = d.ID
		}
	}
	path := "/ui/decisions/" + blockID + "/revoke"

	reader := &uiClient{h: h}
	reader.login(testReadToken)
	if w := reader.do("POST", path, url.Values{"csrf": {reader.csrf(t)}, "reason": {"x"}}, nil); w.Code != http.StatusForbidden {
		t.Fatalf("read-only session revoked: %d", w.Code)
	}

	u := &uiClient{h: h}
	u.login(testWriteToken)
	token := u.csrf(t)
	for name, tc := range map[string]struct {
		form url.Values
		hdr  map[string]string
	}{
		"no csrf":           {url.Values{"reason": {"x"}}, nil},
		"wrong csrf":        {url.Values{"csrf": {strings.Repeat("a", 64)}, "reason": {"x"}}, nil},
		"cross-site origin": {url.Values{"csrf": {token}, "reason": {"x"}}, map[string]string{"Origin": "https://evil.example"}},
		"cross-site fetch":  {url.Values{"csrf": {token}, "reason": {"x"}}, map[string]string{"Sec-Fetch-Site": "cross-site"}},
	} {
		if w := u.do("POST", path, tc.form, tc.hdr); w.Code != http.StatusForbidden {
			t.Fatalf("%s: %d", name, w.Code)
		}
	}
	if _, c := h.check("ip=203.0.113.9"); c.Action != "block" {
		t.Fatal("a rejected request changed state")
	}
	before := h.store.AuditCount()
	if w := u.do("POST", path, url.Values{"csrf": {token}, "reason": {"false positive"}}, map[string]string{"Origin": "http://example.com"}); w.Code != http.StatusSeeOther {
		t.Fatalf("revoke: %d %s", w.Code, w.Body.String())
	}
	// Only the block was revoked; the still-active throttle now applies.
	if _, c := h.check("ip=203.0.113.9"); c.Action != "throttle" {
		t.Fatalf("after revoking the block: %+v, want the remaining throttle", c)
	}
	last := h.store.Audits[len(h.store.Audits)-1]
	if h.store.AuditCount() != before+1 || last.Action != "ui.decisions.revoke" || last.Actor != "admin:ops" || last.Details["reason"] != "false positive" {
		t.Fatalf("audit %+v", last)
	}
}

// [I3] Stored text is escaped; raw identifiers stay off the pages.
func TestDashboardEscapesAndHidesRawValues(t *testing.T) {
	h := newHarness(t, nil)
	for i := 0; i < 5; i++ {
		h.ingest("claim.rejected", map[string]string{"ip": "203.0.113.9"}, map[string]string{"tx_hash": "0xdeadbeef"})
	}
	w := h.adminReq("POST", "/v1/allowlist", testWriteToken, map[string]string{"kind": "account", "value": "acc-1", "reason": `<script>alert(1)</script>`})
	if w.Code != 200 {
		t.Fatal(w.Code)
	}
	u := &uiClient{h: h}
	u.login(testReadToken)
	token := u.csrf(t)
	w = u.do("POST", "/ui/explain", url.Values{"csrf": {token}, "kind": {"account"}, "value": {"acc-1"}}, nil)
	body := w.Body.String()
	if w.Code != 200 || strings.Contains(body, "<script>alert") || !strings.Contains(body, "&lt;script&gt;alert(1)&lt;/script&gt;") {
		t.Fatalf("explain page not escaped: %d", w.Code)
	}
	for _, p := range []string{"/ui/", "/ui/decisions", "/ui/incidents"} {
		if b := u.do("GET", p, nil, nil).Body.String(); strings.Contains(b, "203.0.113.9") {
			t.Fatalf("%s shows a raw IP", p)
		}
	}
	incs := h.incidents()
	if b := u.do("GET", "/ui/incidents/"+incs[0].ID, nil, nil); b.Code != 200 || strings.Contains(b.Body.String(), "203.0.113.9") {
		t.Fatalf("incident page: %d", b.Code)
	}
}

func TestDashboardLoginRateLimited(t *testing.T) {
	h := newHarness(t, nil)
	u := &uiClient{h: h}
	limited := false
	for i := 0; i < 40; i++ {
		if u.login("wrong-token-0123456789abcdef0123456789").Code == http.StatusTooManyRequests {
			limited = true
		}
	}
	if !limited {
		t.Fatal("login brute force not rate-limited")
	}
}
