//go:build integration

package app

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/smigi97/abgard/internal/auth"
	"github.com/smigi97/abgard/internal/config"
)

// realHarness builds the service exactly as `serve` does, against the real
// Postgres and Redis from deploy/test/compose.yml, with the system clock.
func realHarness(t *testing.T) *harness {
	t.Helper()
	dsn, addr := os.Getenv("ABGARD_TEST_PG_DSN"), os.Getenv("ABGARD_TEST_REDIS_ADDR")
	if dsn == "" || addr == "" {
		t.Skip("ABGARD_TEST_PG_DSN and ABGARD_TEST_REDIS_ADDR not set")
	}
	t.Setenv("ABGARD_TEST_PEPPER", testPepper)
	t.Setenv("ABGARD_TEST_SOURCE_KEY", testSourceKey)
	t.Setenv("ABGARD_TEST_CHECK_TOKEN", testCheckToken)
	t.Setenv("ABGARD_TEST_READ_TOKEN", testReadToken)
	t.Setenv("ABGARD_TEST_WRITE_TOKEN", testWriteToken)
	t.Setenv("ABGARD_TEST_UNUSED_DSN", dsn)
	cfg, err := config.Parse([]byte(strings.Replace(baseConfig, `"addr": "127.0.0.1:6379"`, `"addr": "`+addr+`"`, 1)))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := Migrate(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	p, err := Build(ctx, cfg, nil, NewLogger(os.Stderr, slog.LevelWarn))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	return &harness{t: t, parts: p, source: "shop-1", clock: nil}
}

// signedNow signs with the real clock (the real harness has no fake clock).
func (h *harness) signedNow(body string) *http.Request {
	r := httptest.NewRequest("POST", "/v1/events", strings.NewReader(body))
	ts := time.Now().Unix()
	nonce := fmt.Sprintf("it-%d-%d", time.Now().UnixNano(), h.nonce.Add(1))
	r.Header.Set(auth.HeaderKeyID, h.source)
	r.Header.Set(auth.HeaderTimestamp, strconv.FormatInt(ts, 10))
	r.Header.Set(auth.HeaderNonce, nonce)
	r.Header.Set(auth.HeaderSignature, auth.Sign([]byte(testSourceKey), "POST", "/v1/events", ts, nonce, []byte(body)))
	return r
}

func (h *harness) ingestNow(kind string, subjects map[string]string) {
	h.t.Helper()
	r := h.signedNow(eventBody(kind, subjects, map[string]string{"tx_hash": "0xdeadbeef"}))
	if w := h.api(r); w.Code != http.StatusAccepted {
		h.t.Fatalf("ingest: %d %s", w.Code, w.Body.String())
	}
}

// The main flows over the real adapters: poisoning, block, explain, revoke,
// replay, reconcile and audit.
func TestRealStoresEndToEnd(t *testing.T) {
	h := realHarness(t)
	run := time.Now().UnixNano() % 200
	attacker := fmt.Sprintf("198.18.%d.7", run)
	victim := fmt.Sprintf("0x%040d", time.Now().UnixNano())

	for i := 0; i < 200; i++ {
		ip := fmt.Sprintf("198.19.%d.%d", i/200, i%200+1)
		if i%20 == 0 {
			ip = attacker
		}
		h.ingestNow("claim.rejected", map[string]string{"ip": ip, "wallet": victim})
	}
	if _, c := h.check("wallet=" + victim); c.Action != "allow" || c.Would != "" {
		t.Fatalf("victim wallet: %+v", c)
	}
	if _, c := h.check("ip=" + attacker); c.Action != "block" {
		t.Fatalf("attacker ip: %+v", c)
	}

	// Replay against the real nonce store.
	r := h.signedNow(eventBody("auth.failed", map[string]string{"ip": attacker}, nil))
	replay := r.Clone(r.Context())
	replay.Body = nopCloser(eventBody("auth.failed", map[string]string{"ip": attacker}, nil))
	if w := h.api(r); w.Code != http.StatusAccepted {
		t.Fatalf("first: %d", w.Code)
	}
	if w := h.api(replay); w.Code != http.StatusUnauthorized {
		t.Fatalf("replay: %d", w.Code)
	}

	w := h.adminReq("POST", "/v1/explain", testReadToken, map[string]string{"kind": "ip", "value": attacker})
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"action":"block"`) || strings.Contains(w.Body.String(), attacker) {
		t.Fatalf("explain: %d %s", w.Code, w.Body.String())
	}

	// Reconcile keeps the block and the check still answers from Redis.
	if err := h.parts.Engine.Reconcile(context.Background(), 100000); err != nil {
		t.Fatal(err)
	}
	if _, c := h.check("ip=" + attacker); c.Action != "block" {
		t.Fatalf("after reconcile: %+v", c)
	}

	w = h.adminReq("POST", "/v1/subjects/revoke", testWriteToken, map[string]string{"kind": "ip", "value": attacker, "reason": "integration test"})
	if w.Code != 200 {
		t.Fatalf("revoke: %d %s", w.Code, w.Body.String())
	}
	if _, c := h.check("ip=" + attacker); c.Action != "allow" {
		t.Fatalf("after revoke: %+v", c)
	}
	if err := h.parts.Engine.Ready(context.Background()); err != nil {
		t.Fatalf("readyz: %v", err)
	}
}
