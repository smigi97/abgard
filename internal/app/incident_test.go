package app

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/smigi97/abgard/internal/config"
	"github.com/smigi97/abgard/internal/core"
)

func (h *harness) incidents() []core.Incident {
	h.t.Helper()
	in, err := h.store.ListIncidents(context.Background(), "", 100)
	if err != nil {
		h.t.Fatal(err)
	}
	return in
}

// A burst from one IP is one incident; it is opened, escalated when it
// reaches block, and closed after the quiet period. Alerts carry no raw
// identifiers.
func TestIncidentLifecycle(t *testing.T) {
	h := newHarness(t, nil)
	for i := 0; i < 5; i++ {
		h.ingest("claim.rejected", map[string]string{"ip": "203.0.113.9", "wallet": "0x2222222222222222222222222222222222222222"}, map[string]string{"tx_hash": "0xdeadbeef"})
		h.clock.Advance(time.Second)
	}
	incs := h.incidents()
	if len(incs) != 1 {
		t.Fatalf("%d incidents, want 1", len(incs))
	}
	in := incs[0]
	if in.Status != core.IncidentOpen || in.MaxAction != core.ActionBlock || in.DecisionCount < 3 || in.SubjectCount != 2 || in.Title != "claim.rejected from shop" {
		t.Fatalf("incident %+v", in)
	}
	if got := strings.Join(h.alerts.types(), ","); got != "incident.opened,incident.escalated" {
		t.Fatalf("alerts %s", got)
	}
	h.clock.Advance(31 * time.Minute)
	if n, err := h.parts.Engine.CloseQuietIncidents(context.Background()); err != nil || n != 1 {
		t.Fatalf("close: %d %v", n, err)
	}
	if got := h.alerts.types(); got[len(got)-1] != "incident.closed" {
		t.Fatalf("alerts %v", got)
	}
	for _, a := range h.alerts.got {
		if strings.Contains(a.Text+a.Title, "203.0.113.9") || strings.Contains(a.Text+a.Title, "0x2222") {
			t.Fatalf("alert leaks an identifier: %+v", a)
		}
	}
	// Once the block has expired, a new burst opens a new incident.
	h.clock.Advance(time.Hour)
	for i := 0; i < 3; i++ {
		h.ingest("claim.rejected", map[string]string{"ip": "203.0.113.9"}, nil)
	}
	if n := len(h.incidents()); n != 2 {
		t.Fatalf("%d incidents after a new burst, want 2", n)
	}
}

// IP rotation: decisions for different IPs that share a wallet join the
// same incident.
func TestIncidentGroupsBySharedSubject(t *testing.T) {
	h := newHarness(t, func(c *config.Config) { f := false; c.Incidents.GroupByKind = &f })
	wallet := "0x2222222222222222222222222222222222222222"
	for i := 0; i < 4; i++ {
		ip := fmt.Sprintf("198.51.100.%d", i+1)
		for j := 0; j < 3; j++ {
			h.ingest("claim.rejected", map[string]string{"ip": ip, "wallet": wallet}, nil)
		}
	}
	h.ingest("claim.rejected", map[string]string{"ip": "192.0.2.1"}, nil)
	h.ingest("claim.rejected", map[string]string{"ip": "192.0.2.1"}, nil)
	incs := h.incidents()
	if len(incs) != 2 {
		t.Fatalf("%d incidents, want 2 (one rotation burst, one unrelated)", len(incs))
	}
	var big core.Incident
	for _, in := range incs {
		if in.SubjectCount > big.SubjectCount {
			big = in
		}
	}
	if big.SubjectCount != 5 { // 4 IPs + the wallet
		t.Fatalf("rotation incident has %d subjects", big.SubjectCount)
	}
}

// With group_by_kind (the default), the same source and event kind joins
// the burst even when no subject is shared, which catches IP rotation with
// fresh fabricated wallets each time.
func TestIncidentGroupsByKind(t *testing.T) {
	h := newHarness(t, nil)
	for i := 0; i < 4; i++ {
		for j := 0; j < 2; j++ {
			h.ingest("claim.rejected", map[string]string{"ip": fmt.Sprintf("198.51.100.%d", i+1), "wallet": fmt.Sprintf("0x%040d", i)}, nil)
		}
	}
	if n := len(h.incidents()); n != 1 {
		t.Fatalf("%d incidents, want 1", n)
	}
}

func TestIncidentsAPI(t *testing.T) {
	h := newHarness(t, nil)
	for i := 0; i < 5; i++ {
		h.ingest("claim.rejected", map[string]string{"ip": "203.0.113.9"}, nil)
	}
	if w := h.adminReq("GET", "/v1/incidents", testCheckToken, nil); w.Code != 401 {
		t.Fatalf("check token on incidents: %d", w.Code)
	}
	w := h.adminReq("GET", "/v1/incidents?status=open", testReadToken, nil)
	var out struct {
		Incidents []struct{ ID, Status, MaxAction string } `json:"incidents"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || w.Code != 200 || len(out.Incidents) != 1 {
		t.Fatalf("list: %d %s", w.Code, w.Body.String())
	}
	w = h.adminReq("GET", "/v1/incidents/"+out.Incidents[0].ID, testReadToken, nil)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"timeline"`) || strings.Contains(w.Body.String(), "203.0.113.9") {
		t.Fatalf("get: %d %s", w.Code, w.Body.String())
	}
	if w := h.adminReq("GET", "/v1/incidents?status=evil", testReadToken, nil); w.Code != 400 {
		t.Fatalf("bad status: %d", w.Code)
	}
}

// [D] Dependency alerts fire once per state change.
func TestDependencyWatcher(t *testing.T) {
	h := newHarness(t, nil)
	w := &DependencyWatcher{Engine: h.parts.Engine}
	ctx := context.Background()
	w.Check(ctx)
	h.cache.SetDown(true)
	w.Check(ctx)
	w.Check(ctx)
	h.cache.SetDown(false)
	w.Check(ctx)
	if got := strings.Join(h.alerts.types(), ","); got != "dependency.down,dependency.up" {
		t.Fatalf("alerts %s", got)
	}
}

// An automatic allowlist refresh keeps an administrator's reason and author.
func TestAutoAllowlistKeepsAdminEntry(t *testing.T) {
	h := newHarness(t, nil)
	if w := h.adminReq("POST", "/v1/allowlist", testWriteToken, map[string]string{"kind": "account", "value": "buyer-1", "reason": "VIP, checked by support"}); w.Code != 200 {
		t.Fatal(w.Code)
	}
	h.ingest("payment.verified", map[string]string{"ip": "203.0.113.20", "account": "buyer-1"}, nil)
	k, _ := h.parts.Engine.SubjectKey("account", "buyer-1")
	e, _ := h.store.GetAllow(context.Background(), k, h.clock.Now())
	if e == nil || e.Reason != "VIP, checked by support" || e.AddedBy != "admin:ops" || e.ExpiresAt != nil {
		t.Fatalf("allowlist entry %+v", e)
	}
}
