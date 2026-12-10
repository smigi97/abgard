package app

// Each test here tries to break one security requirement. IDs refer to
// docs/threat-model.md.

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/smigi97/abgard/internal/auth"
	"github.com/smigi97/abgard/internal/config"
	"github.com/smigi97/abgard/internal/core"
)

// [T-1] Unsigned, wrongly signed, re-targeted or altered requests are refused.
func TestIngestRejectsBadSignatures(t *testing.T) {
	h := newHarness(t, nil)
	body := eventBody("auth.failed", map[string]string{"ip": "203.0.113.5"}, nil)
	cases := map[string]func(r *http.Request){
		"no headers": func(r *http.Request) {
			for _, k := range []string{auth.HeaderKeyID, auth.HeaderTimestamp, auth.HeaderNonce, auth.HeaderSignature} {
				r.Header.Del(k)
			}
		},
		"unknown key id": func(r *http.Request) { r.Header.Set(auth.HeaderKeyID, "nope") },
		"wrong secret": func(r *http.Request) {
			ts, _ := strconv.ParseInt(r.Header.Get(auth.HeaderTimestamp), 10, 64)
			r.Header.Set(auth.HeaderSignature, auth.Sign([]byte(testOtherSecret), "POST", "/v1/events", ts, r.Header.Get(auth.HeaderNonce), []byte(body)))
		},
		"signed for another path": func(r *http.Request) {
			ts, _ := strconv.ParseInt(r.Header.Get(auth.HeaderTimestamp), 10, 64)
			r.Header.Set(auth.HeaderSignature, auth.Sign([]byte(testSourceKey), "POST", "/v1/other", ts, r.Header.Get(auth.HeaderNonce), []byte(body)))
		},
		"body altered after signing": func(r *http.Request) {
			altered := strings.Replace(body, "203.0.113.5", "203.0.113.6", 1)
			r.Body = http.NoBody
			*r = *r.WithContext(r.Context())
			r.Body = nopCloser(altered)
			r.ContentLength = int64(len(altered))
		},
		"short nonce":       func(r *http.Request) { r.Header.Set(auth.HeaderNonce, "abc") },
		"garbage signature": func(r *http.Request) { r.Header.Set(auth.HeaderSignature, strings.Repeat("zz", 32)) },
	}
	for name, mod := range cases {
		t.Run(name, func(t *testing.T) {
			w := h.api(h.signed(body, mod))
			if w.Code != http.StatusUnauthorized {
				t.Fatalf("got %d, want 401", w.Code)
			}
			if strings.Contains(w.Body.String(), "key") || strings.Contains(w.Body.String(), "signature") {
				t.Fatalf("error reveals which check failed: %s", w.Body.String())
			}
		})
	}
	if h.store.EventCount() != 0 {
		t.Fatal("rejected requests stored events")
	}
	if w := h.api(h.signed(body, nil)); w.Code != http.StatusAccepted {
		t.Fatalf("valid request: got %d %s", w.Code, w.Body.String())
	}
}

// [T-2] Replays and stale or future timestamps are refused.
func TestIngestRejectsReplayAndStaleTimestamps(t *testing.T) {
	h := newHarness(t, nil)
	body := eventBody("auth.failed", map[string]string{"ip": "203.0.113.5"}, nil)
	r1 := h.signed(body, nil)
	replay := r1.Clone(r1.Context())
	replay.Body = nopCloser(body)
	if w := h.api(r1); w.Code != http.StatusAccepted {
		t.Fatalf("first: %d", w.Code)
	}
	if w := h.api(replay); w.Code != http.StatusUnauthorized {
		t.Fatalf("replay: got %d, want 401", w.Code)
	}
	for name, shift := range map[string]time.Duration{"stale": -2 * time.Minute, "future": 2 * time.Minute} {
		ts := h.clock.Now().Add(shift).Unix()
		w := h.api(h.signed(body, func(r *http.Request) {
			n := r.Header.Get(auth.HeaderNonce)
			r.Header.Set(auth.HeaderTimestamp, strconv.FormatInt(ts, 10))
			r.Header.Set(auth.HeaderSignature, auth.Sign([]byte(testSourceKey), "POST", "/v1/events", ts, n, []byte(body)))
		}))
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("%s timestamp: got %d, want 401", name, w.Code)
		}
	}
}

// [T-3] The source comes from the key, never from the body.
func TestSourceComesFromKey(t *testing.T) {
	h := newHarness(t, nil)
	body := `{"source":"admin","events":[{"kind":"auth.failed","source":"other","subjects":{"ip":"203.0.113.5"}}]}`
	if w := h.api(h.signed(body, nil)); w.Code != http.StatusAccepted {
		t.Fatalf("got %d %s", w.Code, w.Body.String())
	}
	k, _ := h.parts.Engine.SubjectKey("ip", "203.0.113.5")
	evs, _ := h.store.EventsBySubject(context.Background(), k, 10)
	if len(evs) != 1 || evs[0].Source != "shop" {
		t.Fatalf("event source = %+v", evs)
	}
}

// [T-4] Block poisoning: an attacker submits a victim's wallet 1,000 times
// from rotating IPs. The victim's wallet is never throttled or blocked; the
// attacker IP that repeats is.
func TestBlockPoisoningVictimWalletNeverBlocked(t *testing.T) {
	h := newHarness(t, nil)
	victim := "0xAbC0000000000000000000000000000000000001"
	for i := 0; i < 1000; i++ {
		ip := fmt.Sprintf("198.51.%d.%d", i/250, i%250+1)
		if i%10 == 0 {
			ip = "203.0.113.66" // one attacker IP repeats
		}
		h.ingest("claim.rejected", map[string]string{"ip": ip, "wallet": victim}, map[string]string{"tx_hash": "0xdeadbeef"})
	}
	for _, d := range h.store.AllDecisions() {
		if d.Subject.Kind == "wallet" && d.Action > core.ActionWatch {
			t.Fatalf("victim wallet got %s", d.Action)
		}
		if d.Subject.Provenance == core.Claimed && d.Action > core.ActionWatch {
			t.Fatalf("claimed subject got %s", d.Action)
		}
	}
	if code, c := h.check("wallet=" + strings.ToLower(victim)); code != 200 || c.Action != "allow" || c.Would != "" {
		t.Fatalf("victim wallet check = %d %+v", code, c)
	}
	if _, c := h.check("wallet=" + victim + "&account=victim-account"); c.Action != "allow" {
		t.Fatalf("victim with account = %+v", c)
	}
	if _, c := h.check("ip=203.0.113.66"); c.Action != "block" {
		t.Fatalf("repeating attacker IP = %+v, want block", c)
	}
}

// [T-4] A source that does not attest IPs cannot get an IP blocked.
func TestUnattestedSubjectCannotBeBlocked(t *testing.T) {
	h := newHarness(t, func(c *config.Config) { c.Sources[0].Attests = []string{"account"} })
	for i := 0; i < 50; i++ {
		h.ingest("claim.rejected", map[string]string{"ip": "192.0.2.10"}, nil)
	}
	if _, c := h.check("ip=192.0.2.10"); c.Action != "allow" || c.Would != "" {
		t.Fatalf("unattested ip = %+v", c)
	}
}

// [T-5] Oversized, deeply nested and over-long payloads are refused.
func TestIngestBounds(t *testing.T) {
	h := newHarness(t, nil)
	big := `{"events":[{"kind":"auth.failed","subjects":{"ip":"203.0.113.5"},"fields":{"x":"` + strings.Repeat("a", 70<<10) + `"}}]}`
	if w := h.api(h.signed(big, nil)); w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("big body: %d", w.Code)
	}
	deep := strings.Repeat(`{"a":`, 50) + `1` + strings.Repeat(`}`, 50)
	if w := h.api(h.signed(deep, nil)); w.Code != http.StatusBadRequest {
		t.Fatalf("deep nesting: %d", w.Code)
	}
	var evs []string
	for i := 0; i < 51; i++ {
		evs = append(evs, `{"kind":"auth.failed","subjects":{"ip":"203.0.113.5"}}`)
	}
	if w := h.api(h.signed(`{"events":[`+strings.Join(evs, ",")+`]}`, nil)); w.Code != http.StatusBadRequest {
		t.Fatalf("too many events: %d", w.Code)
	}
	subjects := `{"kind":"auth.failed","subjects":{"ip":"1.1.1.1"},"fields":{` + manyFields(20) + `}}`
	if w := h.api(h.signed(`{"events":[`+subjects+`]}`, nil)); w.Code != http.StatusBadRequest {
		t.Fatalf("too many fields: %d", w.Code)
	}
	if h.store.EventCount() != 0 {
		t.Fatal("rejected payloads stored events")
	}
}

func manyFields(n int) string {
	var f []string
	for i := 0; i < n; i++ {
		f = append(f, fmt.Sprintf(`"f%d":"v"`, i))
	}
	return strings.Join(f, ",")
}

// [T-6] Control characters cannot reach logs, stores or the dashboard.
func TestControlCharactersRejected(t *testing.T) {
	h := newHarness(t, nil)
	for name, body := range map[string]string{
		"newline in field":  eventBody("auth.failed", map[string]string{"ip": "203.0.113.5"}, map[string]string{"note": "a\nb"}),
		"escape in subject": eventBody("auth.failed", map[string]string{"ip": "203.0.113.5", "account": "x\x1b[31m"}, nil),
		"bidi override":     eventBody("auth.failed", map[string]string{"ip": "203.0.113.5", "account": "x\u202ey"}, nil),
		"unknown kind":      eventBody("evil.kind", map[string]string{"ip": "203.0.113.5"}, nil),
	} {
		if w := h.api(h.signed(body, nil)); w.Code != http.StatusBadRequest {
			t.Fatalf("%s: got %d", name, w.Code)
		}
	}
}

// [T-7] A source over its rate gets 429.
func TestIngestRateLimit(t *testing.T) {
	h := newHarness(t, func(c *config.Config) { c.Sources[0].RatePerSec, c.Sources[0].Burst = 1, 3 })
	codes := map[int]int{}
	for i := 0; i < 6; i++ {
		codes[h.api(h.signed(eventBody("auth.failed", map[string]string{"ip": "203.0.113.5"}, nil), nil)).Code]++
	}
	if codes[http.StatusTooManyRequests] == 0 {
		t.Fatalf("no 429 in %v", codes)
	}
}

// [T-8] Every cache key has a TTL and high-cardinality input does not
// accumulate: after the windows pass, the keys are gone.
func TestCacheKeysExpire(t *testing.T) {
	h := newHarness(t, nil)
	for i := 0; i < 2000; i++ {
		h.ingest("auth.failed", map[string]string{"ip": "203.0.113.5", "wallet": fmt.Sprintf("0x%040d", i)}, nil)
	}
	keys := h.cache.Keys()
	for k, ttl := range keys {
		if ttl <= 0 || ttl > 7*24*time.Hour {
			t.Fatalf("key %s has ttl %s", k, ttl)
		}
	}
	h.clock.Advance(8 * 24 * time.Hour)
	if n := len(h.cache.Keys()); n != 0 {
		t.Fatalf("%d keys remain after 8 days", n)
	}
}

// [T-13] /v1/check needs the check scope and never reveals reasons.
func TestCheckAuthAndMinimalAnswer(t *testing.T) {
	h := newHarness(t, nil)
	for i := 0; i < 5; i++ {
		h.ingest("claim.rejected", map[string]string{"ip": "203.0.113.9"}, nil)
	}
	for _, tok := range []string{"", testReadToken, testWriteToken, "Bearer junk"} {
		r := newGet("/v1/check?ip=203.0.113.9")
		if tok != "" {
			r.Header.Set("Authorization", "Bearer "+tok)
		}
		if w := h.api(r); w.Code != http.StatusUnauthorized {
			t.Fatalf("token %q: got %d", tok, w.Code)
		}
	}
	r := newGet("/v1/check?ip=203.0.113.9")
	r.Header.Set("Authorization", "Bearer "+testCheckToken)
	w := h.api(r)
	body := w.Body.String()
	if w.Code != 200 || !strings.Contains(body, `"block"`) {
		t.Fatalf("check: %d %s", w.Code, body)
	}
	for _, leak := range []string{"rejected", "rule", "reason", "score", "id"} {
		if strings.Contains(body, leak) {
			t.Fatalf("check answer leaks %q: %s", leak, body)
		}
	}
}

// [T-14] Revoking takes effect on the next check.
func TestRevokeThenCheck(t *testing.T) {
	h := newHarness(t, nil)
	for i := 0; i < 5; i++ {
		h.ingest("claim.rejected", map[string]string{"ip": "203.0.113.9"}, nil)
	}
	if _, c := h.check("ip=203.0.113.9"); c.Action != "block" {
		t.Fatalf("before revoke: %+v", c)
	}
	w := h.adminReq("POST", "/v1/subjects/revoke", testWriteToken, map[string]string{"kind": "ip", "value": "203.0.113.9", "reason": "false positive"})
	if w.Code != 200 {
		t.Fatalf("revoke: %d %s", w.Code, w.Body.String())
	}
	if _, c := h.check("ip=203.0.113.9"); c.Action != "allow" || c.Would != "" {
		t.Fatalf("after revoke: %+v", c)
	}
}

// [T-16] Allowlisted subjects are never auto-enforced, including via
// auto-allowlisting from a verified payment.
func TestAllowlistFirst(t *testing.T) {
	h := newHarness(t, nil)
	h.ingest("payment.verified", map[string]string{"ip": "203.0.113.20", "account": "buyer-1"}, nil)
	for i := 0; i < 20; i++ {
		h.ingest("claim.rejected", map[string]string{"account": "buyer-1"}, nil)
	}
	for _, d := range h.store.AllDecisions() {
		if d.Subject.Kind == "account" && d.Action > core.ActionWatch {
			t.Fatalf("allowlisted account got %s", d.Action)
		}
	}
	// The IP was not auto-allowlisted (only accounts are), so laundering an
	// IP through one purchase does not work.
	for i := 0; i < 10; i++ {
		h.ingest("claim.rejected", map[string]string{"ip": "203.0.113.20"}, nil)
	}
	if _, c := h.check("ip=203.0.113.20"); c.Action != "block" {
		t.Fatalf("ip should not be allowlisted by a purchase: %+v", c)
	}
	// An allowlisted account passes even from a blocked IP.
	if _, c := h.check("ip=203.0.113.20&account=buyer-1"); c.Action != "allow" {
		t.Fatalf("allowlisted account on blocked ip: %+v", c)
	}
}

// [T-17] The kill switch stops enforcement at once and is audited.
func TestKillSwitch(t *testing.T) {
	h := newHarness(t, nil)
	for i := 0; i < 5; i++ {
		h.ingest("claim.rejected", map[string]string{"ip": "203.0.113.9"}, nil)
	}
	w := h.adminReq("POST", "/v1/killswitch", testWriteToken, map[string]any{"on": true, "reason": "incident"})
	if w.Code != 200 {
		t.Fatalf("kill switch: %d %s", w.Code, w.Body.String())
	}
	if _, c := h.check("ip=203.0.113.9"); c.Action != "allow" || c.Would != "block" {
		t.Fatalf("with kill switch: %+v", c)
	}
	if on, _ := h.store.GetBool(context.Background(), "kill_switch"); !on {
		t.Fatal("kill switch not persisted")
	}
}

// Dry-run is the default: without enforcement.enabled nothing is enforced.
func TestDryRunByDefault(t *testing.T) {
	cfg, err := config.Parse([]byte(strings.Replace(strings.Replace(baseConfig, `"enforcement": {"enabled": true},`, ``, 1), `"responders": {"check": {"enforce": true}, "auth_request": {"enforce": true}}`, `"responders": {}`, 1)))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Enforcement.Enabled || cfg.Responders.Check.Enforce || cfg.Responders.AuthRequest.Enforce || cfg.Enforcers.DenyFile.Enforce {
		t.Fatal("enforcement must default to off")
	}
	h := newHarness(t, func(c *config.Config) { c.Enforcement.Enabled = false })
	for i := 0; i < 5; i++ {
		h.ingest("claim.rejected", map[string]string{"ip": "203.0.113.9"}, nil)
	}
	if _, c := h.check("ip=203.0.113.9"); c.Action != "allow" || !c.DryRun || c.Would != "block" {
		t.Fatalf("dry run: %+v", c)
	}
	// The responder flag alone also gates enforcement.
	h2 := newHarness(t, func(c *config.Config) { c.Responders.Check.Enforce = false })
	for i := 0; i < 5; i++ {
		h2.ingest("claim.rejected", map[string]string{"ip": "203.0.113.9"}, nil)
	}
	if _, c := h2.check("ip=203.0.113.9"); c.Action != "allow" || c.Would != "block" {
		t.Fatalf("responder not enforcing: %+v", c)
	}
}

// [T-18] Admin routes need a token with the right scope.
func TestAdminAuthAndScopes(t *testing.T) {
	h := newHarness(t, nil)
	body := map[string]string{"kind": "account", "value": "a1", "reason": "test"}
	if w := h.adminReq("POST", "/v1/allowlist", "", body); w.Code != 401 {
		t.Fatalf("no token: %d", w.Code)
	}
	if w := h.adminReq("POST", "/v1/allowlist", testCheckToken, body); w.Code != 401 {
		t.Fatalf("check token: %d", w.Code)
	}
	if w := h.adminReq("POST", "/v1/allowlist", testReadToken, body); w.Code != 401 {
		t.Fatalf("read token on write route: %d", w.Code)
	}
	if w := h.adminReq("GET", "/v1/decisions", testReadToken, nil); w.Code != 200 {
		t.Fatalf("read token on read route: %d", w.Code)
	}
	if w := h.adminReq("POST", "/v1/allowlist", testWriteToken, body); w.Code != 200 {
		t.Fatalf("write token: %d %s", w.Code, w.Body.String())
	}
}

// [T-18] Admin requests are rate-limited per peer.
func TestAdminRateLimit(t *testing.T) {
	h := newHarness(t, nil)
	limited := false
	for i := 0; i < 50; i++ {
		if h.adminReq("GET", "/v1/decisions", "wrong-token", nil).Code == http.StatusTooManyRequests {
			limited = true
		}
	}
	if !limited {
		t.Fatal("admin brute force was not rate-limited")
	}
}

// [R1] Every admin action is audited before it runs; if the audit log is
// down, nothing changes.
func TestAdminActionsAudited(t *testing.T) {
	h := newHarness(t, nil)
	before := h.store.AuditCount()
	h.adminReq("POST", "/v1/allowlist", testWriteToken, map[string]string{"kind": "account", "value": "a1", "reason": "vip"})
	h.adminReq("POST", "/v1/explain", testReadToken, map[string]string{"kind": "account", "value": "a1"})
	if got := h.store.AuditCount() - before; got != 2 {
		t.Fatalf("audited %d actions, want 2", got)
	}
	last := h.store.Audits[len(h.store.Audits)-1]
	if last.Actor != "admin:viewer" || last.Action != "explain" || strings.Contains(last.Target, "a1") {
		t.Fatalf("audit entry %+v (target must be the hash, not the raw value)", last)
	}
	h.store.SetDown(true)
	w := h.adminReq("POST", "/v1/killswitch", testWriteToken, map[string]any{"on": true, "reason": "x"})
	h.store.SetDown(false)
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("with audit down: %d", w.Code)
	}
	if h.parts.Engine.KillSwitch() {
		t.Fatal("kill switch changed without an audit record")
	}
}

// [T-21] Raw IPs are kept only while a decision is active.
func TestRawValuesClearedAfterExpiry(t *testing.T) {
	h := newHarness(t, nil)
	for i := 0; i < 5; i++ {
		h.ingest("claim.rejected", map[string]string{"ip": "203.0.113.9", "account": "acc-9"}, nil)
	}
	hasRaw := func() (ip, other bool) {
		for _, d := range h.store.AllDecisions() {
			if d.Subject.Raw != "" {
				if d.Subject.Kind == "ip" {
					ip = true
				} else {
					other = true
				}
			}
		}
		return
	}
	ip, other := hasRaw()
	if !ip || other {
		t.Fatalf("raw values: ip=%v other=%v (want only ip)", ip, other)
	}
	h.clock.Advance(25 * time.Hour)
	if err := h.parts.Engine.Maintain(context.Background(), 30*24*time.Hour, 180*24*time.Hour); err != nil {
		t.Fatal(err)
	}
	if ip, _ := hasRaw(); ip {
		t.Fatal("raw ip kept after expiry")
	}
	k, _ := h.parts.Engine.SubjectKey("ip", "203.0.113.9")
	evs, _ := h.store.EventsBySubject(context.Background(), k, 10)
	for _, e := range evs {
		for _, s := range e.Subjects {
			if s.Raw != "" {
				t.Fatal("events keep raw subject values")
			}
		}
	}
}

// [T-22] Secrets never appear in logs.
func TestSecretsNotLogged(t *testing.T) {
	h := newHarness(t, nil)
	h.ingest("claim.rejected", map[string]string{"ip": "203.0.113.9"}, nil)
	h.api(h.signed("{bad json", nil))
	h.adminReq("GET", "/v1/decisions", testWriteToken, nil)
	h.cache.SetDown(true)
	h.api(h.signed(eventBody("auth.failed", map[string]string{"ip": "203.0.113.9"}, nil), nil))
	h.cache.SetDown(false)
	logs := h.logs.String()
	for _, s := range []string{testPepper, testSourceKey, testCheckToken, testReadToken, testWriteToken} {
		if strings.Contains(logs, s) {
			t.Fatalf("secret found in logs")
		}
	}
	if strings.Contains(logs, "203.0.113.9") {
		t.Fatal("raw IP found in logs")
	}
}

// [T-23] A forged cache entry is removed by reconcile, and a lost one is
// restored.
func TestReconcileRepairsCache(t *testing.T) {
	h := newHarness(t, nil)
	for i := 0; i < 5; i++ {
		h.ingest("claim.rejected", map[string]string{"ip": "203.0.113.9"}, nil)
	}
	victim, _ := h.parts.Engine.SubjectKey("ip", "192.0.2.77")
	h.cache.Put("d:"+victim.String(), core.CachedDecision{ID: "forged", Action: core.ActionBlock, Mode: core.ModeEnforce, ExpiresAt: h.clock.Now().Add(time.Hour)}, time.Hour)
	real, _ := h.parts.Engine.SubjectKey("ip", "203.0.113.9")
	_ = h.cache.DeleteDecision(context.Background(), real)
	if _, c := h.check("ip=192.0.2.77"); c.Action != "block" {
		t.Fatal("test setup: forged entry not visible")
	}
	if err := h.parts.Engine.Reconcile(context.Background(), 1000); err != nil {
		t.Fatal(err)
	}
	if _, c := h.check("ip=192.0.2.77"); c.Action != "allow" {
		t.Fatalf("forged entry survived reconcile: %+v", c)
	}
	if _, c := h.check("ip=203.0.113.9"); c.Action != "block" {
		t.Fatalf("lost entry not restored: %+v", c)
	}
}

// [T-11][T-24] Outages: a cache outage fails checks open and refuses
// ingest; a store outage refuses ingest and keeps serving cached decisions.
func TestOutages(t *testing.T) {
	h := newHarness(t, nil)
	for i := 0; i < 5; i++ {
		h.ingest("claim.rejected", map[string]string{"ip": "203.0.113.9"}, nil)
	}
	h.cache.SetDown(true)
	if code, c := h.check("ip=203.0.113.9"); code != 200 || c.Action != "allow" {
		t.Fatalf("cache down: check %d %+v, want allow", code, c)
	}
	if h.parts.Engine.Metrics().Get("abgard_fail_open_total", "reason", "cache") == 0 {
		t.Fatal("fail-open not counted")
	}
	if w := h.api(h.signed(eventBody("auth.failed", map[string]string{"ip": "203.0.113.9"}, nil), nil)); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("cache down: ingest %d, want 503", w.Code)
	}
	h.cache.SetDown(false)

	h.store.SetDown(true)
	n := len(h.store.AllDecisions())
	if w := h.api(h.signed(eventBody("claim.rejected", map[string]string{"ip": "203.0.113.10"}, nil), nil)); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("store down: ingest %d, want 503", w.Code)
	}
	if _, c := h.check("ip=203.0.113.9"); c.Action != "block" {
		t.Fatalf("store down: cached decision not served: %+v", c)
	}
	h.store.SetDown(false)
	if len(h.store.AllDecisions()) != n {
		t.Fatal("decisions changed during the store outage")
	}
}

// Decay and escalation with the fake clock.
func TestDecayAndEscalation(t *testing.T) {
	h := newHarness(t, nil)
	ip := "203.0.113.30"
	burst := func() {
		for i := 0; i < 5; i++ {
			h.ingest("claim.rejected", map[string]string{"ip": ip}, nil)
		}
	}
	burst()
	first := blockTTL(h, ip)
	if first != time.Hour {
		t.Fatalf("first block ttl %s, want 1h", first)
	}
	// After the block expires, a new burst is a repeat offence: the second
	// block lasts twice as long.
	h.clock.Advance(3 * time.Hour)
	if _, c := h.check("ip=" + ip); c.Action != "allow" {
		t.Fatalf("after expiry: %+v", c)
	}
	burst()
	second := blockTTL(h, ip)
	if second != 2*first {
		t.Fatalf("second block ttl %s, want %s", second, 2*first)
	}
	// Decay: a single event long after does not re-trigger anything.
	h.clock.Advance(30 * time.Hour)
	before := len(h.store.AllDecisions())
	h.ingest("claim.rejected", map[string]string{"ip": ip}, nil)
	if len(h.store.AllDecisions()) != before {
		t.Fatal("decayed score still produced a decision")
	}
}

func blockTTL(h *harness, ip string) time.Duration {
	h.t.Helper()
	k, _ := h.parts.Engine.SubjectKey("ip", ip)
	var best time.Duration
	for _, d := range h.store.AllDecisions() {
		if d.Subject.Key() == k && d.Action == core.ActionBlock && d.Active(h.clock.Now()) {
			best = d.ExpiresAt.Sub(d.CreatedAt)
		}
	}
	if best == 0 {
		h.t.Fatalf("no active block for %s", ip)
	}
	return best
}

// Explain lists contributing events and the rule that fired.
func TestExplain(t *testing.T) {
	h := newHarness(t, nil)
	for i := 0; i < 5; i++ {
		h.ingest("claim.rejected", map[string]string{"ip": "203.0.113.9"}, map[string]string{"tx_hash": "0xdeadbeef00"})
	}
	w := h.adminReq("POST", "/v1/explain", testReadToken, map[string]string{"kind": "ip", "value": "203.0.113.9"})
	body := w.Body.String()
	if w.Code != 200 || !strings.Contains(body, `"rules":["fabricated","rejected"]`) || !strings.Contains(body, "deadbeef") || !strings.Contains(body, "claim.rejected") {
		t.Fatalf("explain: %d %s", w.Code, body)
	}
	if strings.Contains(body, "203.0.113.9") {
		t.Fatal("explain returns the raw IP")
	}
}

// Turning enforcement on must not leave known attackers unenforced behind
// their old dry-run decisions: new evidence creates enforcing decisions, and
// the cache and checks prefer them.
func TestEnforcementSwitchNotShadowedByDryRun(t *testing.T) {
	dry := newHarness(t, func(c *config.Config) { c.Enforcement.Enabled = false })
	for i := 0; i < 5; i++ {
		dry.ingest("claim.rejected", map[string]string{"ip": "203.0.113.9"}, nil)
	}
	if _, c := dry.check("ip=203.0.113.9"); c.Action != "allow" || c.Would != "block" {
		t.Fatalf("dry-run phase: %+v", c)
	}
	// Restart with enforcement on, same stores; the attacker keeps going.
	live := newHarnessOn(t, nil, dry)
	live.nonce.Store(1_000_000) // shared replay cache: never reuse a nonce
	dry.clock.Advance(time.Minute)
	for i := 0; i < 3; i++ {
		live.ingest("claim.rejected", map[string]string{"ip": "203.0.113.9"}, nil)
	}
	if _, c := live.check("ip=203.0.113.9"); c.Action == "allow" {
		t.Fatalf("attacker unenforced after enabling enforcement: %+v", c)
	}
	if err := live.parts.Engine.Reconcile(context.Background(), 1000); err != nil {
		t.Fatal(err)
	}
	if _, c := live.check("ip=203.0.113.9"); c.Action == "allow" {
		t.Fatalf("reconcile put the dry-run decision back in front: %+v", c)
	}
}
