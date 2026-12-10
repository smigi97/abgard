package app

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/smigi97/abgard/internal/auth"
	"github.com/smigi97/abgard/internal/clock"
	"github.com/smigi97/abgard/internal/config"
	"github.com/smigi97/abgard/internal/core"
	"github.com/smigi97/abgard/internal/memstore"
)

// Test secrets: 32+ bytes, used only here.
const (
	testPepper      = "pepper-for-tests-only-0123456789abcdef"
	testSourceKey   = "source-secret-for-tests-0123456789abcdef"
	testCheckToken  = "check-token-for-tests-0123456789abcdef"
	testReadToken   = "read-token-for-tests-0123456789abcdef!"
	testWriteToken  = "write-token-for-tests-0123456789abcdef"
	testOtherSecret = "a-different-secret-0123456789abcdef!!!"
)

// Example thresholds for tests only. They are not recommendations.
const baseConfig = `{
  "listen": {"api": "127.0.0.1:18081", "admin": "127.0.0.1:18082"},
  "trusted_proxies": ["10.0.0.0/8"],
  "postgres": {"dsn": {"env": "ABGARD_TEST_UNUSED_DSN"}},
  "redis": {"addr": "127.0.0.1:6379"},
  "pepper": {"env": "ABGARD_TEST_PEPPER"},
  "subject_kinds": {
    "ip": {"type": "ip"},
    "account": {},
    "wallet": {"case_fold": true},
    "device": {}
  },
  "event_kinds": {
    "claim.rejected": {"weight": 4},
    "payment.verified": {"weight": 0, "allowlist_ttl": "720h"},
    "auth.failed": {"weight": 1}
  },
  "sources": [{
    "name": "shop", "key_id": "shop-1", "secret": {"env": "ABGARD_TEST_SOURCE_KEY"},
    "attests": ["ip", "account"], "rate_per_sec": 1000, "burst": 100000
  }],
  "tokens": [
    {"name": "nginx", "secret": {"env": "ABGARD_TEST_CHECK_TOKEN"}, "scopes": ["check"]},
    {"name": "viewer", "secret": {"env": "ABGARD_TEST_READ_TOKEN"}, "scopes": ["admin:read"]},
    {"name": "ops", "secret": {"env": "ABGARD_TEST_WRITE_TOKEN"}, "scopes": ["admin:read", "admin:write"]}
  ],
  "detectors": [
    {"name": "rejected", "type": "threshold", "config": {"kinds": ["claim.rejected"], "window": "10m", "count": 1}},
    {"name": "fabricated", "type": "pattern", "config": {"fields": ["tx_hash"], "subject_kinds": ["wallet"], "weight": 3,
      "regex": ["(?i)deadbeef"], "repeat_frac": 0.6}}
  ],
  "policy": {
    "half_life": "30m",
    "ladder": [
      {"action": "watch", "score": 5, "ttl": "10m"},
      {"action": "throttle", "score": 10, "ttl": "15m"},
      {"action": "block", "score": 20, "ttl": "1h"}
    ],
    "escalation_factor": 2, "offence_window": "24h", "max_ttl": "24h"
  },
  "enforcement": {"enabled": true},
  "responders": {"check": {"enforce": true}, "auth_request": {"enforce": true}}
}`

type harness struct {
	t      *testing.T
	parts  *Parts
	store  *memstore.Store
	cache  *memstore.Cache
	clock  *clock.Fake
	logs   *bytes.Buffer
	alerts *alertLog
	nonce  atomic.Int64
	source string
}

func newHarness(t *testing.T, mutate func(*config.Config)) *harness {
	t.Helper()
	return newHarnessOn(t, mutate, nil)
}

// newHarnessOn builds a second service over another harness's stores and
// clock (to simulate a restart with a changed config).
func newHarnessOn(t *testing.T, mutate func(*config.Config), shared *harness) *harness {
	t.Helper()
	t.Setenv("ABGARD_TEST_PEPPER", testPepper)
	t.Setenv("ABGARD_TEST_SOURCE_KEY", testSourceKey)
	t.Setenv("ABGARD_TEST_CHECK_TOKEN", testCheckToken)
	t.Setenv("ABGARD_TEST_READ_TOKEN", testReadToken)
	t.Setenv("ABGARD_TEST_WRITE_TOKEN", testWriteToken)
	cfg, err := config.Parse([]byte(baseConfig))
	if err != nil {
		t.Fatal(err)
	}
	if mutate != nil {
		mutate(cfg)
		if err := cfg.Validate(); err != nil {
			t.Fatal(err)
		}
	}
	clk := clock.NewFake(time.Date(2026, 12, 9, 3, 0, 0, 0, time.UTC))
	st, ca := memstore.NewStore(), memstore.NewCache(clk)
	if shared != nil {
		clk, st, ca = shared.clock, shared.store, shared.cache
	}
	logs := &bytes.Buffer{}
	al := &alertLog{}
	p, err := Build(context.Background(), cfg, &Deps{Store: st, Cache: ca, Clock: clk, Alert: al.add}, NewLogger(logs, slog.LevelDebug))
	if err != nil {
		t.Fatal(err)
	}
	return &harness{t: t, parts: p, store: st, cache: ca, clock: clk, logs: logs, alerts: al, source: "shop-1"}
}

func (h *harness) nextNonce() string {
	return fmt.Sprintf("nonce-%016d", h.nonce.Add(1))
}

// signed builds a signed ingest request.
func (h *harness) signed(body string, mod func(r *http.Request)) *http.Request {
	r := httptest.NewRequest("POST", "/v1/events", strings.NewReader(body))
	ts := h.clock.Now().Unix()
	nonce := h.nextNonce()
	r.Header.Set(auth.HeaderKeyID, h.source)
	r.Header.Set(auth.HeaderTimestamp, strconv.FormatInt(ts, 10))
	r.Header.Set(auth.HeaderNonce, nonce)
	r.Header.Set(auth.HeaderSignature, auth.Sign([]byte(testSourceKey), "POST", "/v1/events", ts, nonce, []byte(body)))
	if mod != nil {
		mod(r)
	}
	return r
}

func (h *harness) api(r *http.Request) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	h.parts.API.ServeHTTP(w, r)
	return w
}

func (h *harness) adminReq(method, path, token string, body any) *httptest.ResponseRecorder {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	r := httptest.NewRequest(method, path, rd)
	r.RemoteAddr = "127.0.0.1:50000"
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	w := httptest.NewRecorder()
	h.parts.Admin.ServeHTTP(w, r)
	return w
}

// ingest sends one event and fails the test unless it is accepted.
func (h *harness) ingest(kind string, subjects map[string]string, fields map[string]string) {
	h.t.Helper()
	w := h.api(h.signed(eventBody(kind, subjects, fields), nil))
	if w.Code != http.StatusAccepted {
		h.t.Fatalf("ingest %s: got %d %s", kind, w.Code, w.Body.String())
	}
}

func eventBody(kind string, subjects map[string]string, fields map[string]string) string {
	ev := map[string]any{"kind": kind, "subjects": subjects}
	if len(fields) > 0 {
		ev["fields"] = fields
	}
	b, _ := json.Marshal(map[string]any{"events": []any{ev}})
	return string(b)
}

type checkResp struct {
	Action string `json:"action"`
	DryRun bool   `json:"dry_run"`
	Would  string `json:"would"`
}

func (h *harness) check(query string) (int, checkResp) {
	h.t.Helper()
	r := httptest.NewRequest("GET", "/v1/check?"+query, nil)
	r.Header.Set("Authorization", "Bearer "+testCheckToken)
	w := h.api(r)
	var c checkResp
	_ = json.Unmarshal(w.Body.Bytes(), &c)
	return w.Code, c
}

type alertLog struct {
	mu  sync.Mutex
	got []core.Notification
}

func (a *alertLog) add(n core.Notification) { a.mu.Lock(); a.got = append(a.got, n); a.mu.Unlock() }

func (a *alertLog) types() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	var out []string
	for _, n := range a.got {
		out = append(out, n.Type)
	}
	return out
}
