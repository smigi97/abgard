package cloudflare

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/smigi97/abgard/internal/core"
)

const (
	acct  = "0123456789abcdef0123456789abcdef"
	list  = "fedcba9876543210fedcba9876543210"
	token = "cf-token-for-tests-0123456789"
)

// mock is a small Cloudflare Lists API: async PUT with operations,
// cursor pagination (3 items per page), bearer auth.
type mock struct {
	mu       sync.Mutex
	items    map[string]string // ip -> comment
	kind     string
	ops      map[string]string // id -> status
	puts     int
	gets     int
	fail429  int  // answer this many requests with 429
	failOp   bool // operations fail
	stuck    bool // operations stay pending
	lastBody string
}

func newMock() *mock { return &mock{items: map[string]string{}, kind: "ip", ops: map[string]string{}} }

func (m *mock) handler(t *testing.T) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		defer m.mu.Unlock()
		if r.Header.Get("Authorization") != "Bearer "+token {
			w.WriteHeader(403)
			fmt.Fprint(w, `{"success":false,"errors":[{"code":10000,"message":"Authentication error"}]}`)
			return
		}
		if m.fail429 > 0 {
			m.fail429--
			w.WriteHeader(429)
			return
		}
		base := "/client/v4/accounts/" + acct + "/rules/lists/"
		ok := func(result any, cursor string) {
			b, _ := json.Marshal(result)
			fmt.Fprintf(w, `{"success":true,"errors":[],"result":%s,"result_info":{"cursors":{"after":%q}}}`, b, cursor)
		}
		switch {
		case r.Method == "GET" && r.URL.Path == base+list:
			ok(map[string]any{"id": list, "kind": m.kind, "name": "abgard_blocked"}, "")
		case r.Method == "GET" && r.URL.Path == base+list+"/items":
			m.gets++
			var ips []string
			for ip := range m.items {
				ips = append(ips, ip)
			}
			sort.Strings(ips)
			start, _ := strconv.Atoi(r.URL.Query().Get("cursor"))
			end := min(start+3, len(ips))
			var page []map[string]string
			for _, ip := range ips[start:end] {
				page = append(page, map[string]string{"id": "item-" + ip, "ip": ip, "comment": m.items[ip]})
			}
			next := ""
			if end < len(ips) {
				next = strconv.Itoa(end)
			}
			ok(page, next)
		case r.Method == "PUT" && r.URL.Path == base+list+"/items":
			m.puts++
			b, _ := io.ReadAll(r.Body)
			m.lastBody = string(b)
			var in []struct{ IP, Comment string }
			if err := json.Unmarshal(b, &in); err != nil {
				w.WriteHeader(400)
				return
			}
			id := fmt.Sprintf("op%d", m.puts)
			status := "completed"
			if m.failOp {
				status = "failed"
			} else if m.stuck {
				status = "pending"
			}
			if status == "completed" {
				m.items = map[string]string{}
				for _, it := range in {
					m.items[it.IP] = it.Comment
				}
			}
			m.ops[id] = status
			ok(map[string]string{"operation_id": id}, "")
		case r.Method == "GET" && strings.HasPrefix(r.URL.Path, base+"bulk_operations/"):
			id := strings.TrimPrefix(r.URL.Path, base+"bulk_operations/")
			ok(map[string]string{"id": id, "status": m.ops[id], "error": map[bool]string{true: "list is full"}[m.ops[id] == "failed"]}, "")
		default:
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
			w.WriteHeader(404)
		}
	})
}

func setup(t *testing.T, o Options) (*Enforcer, *mock, *time.Time) {
	t.Helper()
	m := newMock()
	srv := httptest.NewServer(m.handler(t))
	t.Cleanup(srv.Close)
	now := time.Unix(1_800_000_000, 0)
	o.AccountID, o.ListID, o.Token, o.APIBase, o.AllowHTTP = acct, list, token, srv.URL+"/client/v4", true
	if o.MaxItems == 0 {
		o.MaxItems = 1000
	}
	o.PollTimeout = 3 * time.Second
	o.Now = func() time.Time { return now }
	e, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	return e, m, &now
}

func block(ip string, created time.Time) core.Decision {
	return core.Decision{ID: "d-" + ip, Subject: core.Subject{Kind: "ip", Raw: ip, Provenance: core.Proven},
		Action: core.ActionBlock, Mode: core.ModeEnforce, CreatedAt: created, ExpiresAt: created.Add(time.Hour)}
}

func (m *mock) ips() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []string
	for ip := range m.items {
		out = append(out, ip)
	}
	sort.Strings(out)
	return out
}

// The edge list ends up equal to the active enforced blocks, across pages.
func TestReconcileMakesListEqualDecisions(t *testing.T) {
	e, m, now := setup(t, Options{Enforce: true})
	ctx := context.Background()
	var ds []core.Decision
	for i := 1; i <= 7; i++ {
		ds = append(ds, block(fmt.Sprintf("203.0.113.%d", i), *now))
	}
	ds = append(ds, block("2001:db8:1:2::/64", *now))
	throttle := block("203.0.113.99", *now)
	throttle.Action = core.ActionThrottle
	claimed := block("203.0.113.98", *now)
	claimed.Subject.Provenance = core.Claimed
	dry := block("203.0.113.97", *now)
	dry.Mode = core.ModeDryRun
	ds = append(ds, throttle, claimed, dry)

	changed, n, err := e.Sync(ctx, ds, *now, false)
	if err != nil || !changed || n != 8 {
		t.Fatalf("first sync: %v %d %v", changed, n, err)
	}
	if got := m.ips(); len(got) != 8 || got[0] != "2001:db8:1:2::/64" {
		t.Fatalf("edge list %v", got)
	}
	// Same state: no write, and no read either until VerifyEvery passes.
	gets := m.gets
	if changed, _, err := e.Sync(ctx, ds, *now, false); changed || err != nil || m.gets != gets {
		t.Fatalf("unchanged state caused traffic: %v %v gets %d->%d", changed, err, gets, m.gets)
	}
	// Drift: someone deletes an item and adds one with our prefix. The next
	// verification puts the list back.
	m.mu.Lock()
	delete(m.items, "203.0.113.1")
	m.items["198.51.100.200"] = CommentPrefix + ": stale"
	m.mu.Unlock()
	*now = now.Add(6 * time.Minute)
	if changed, _, err := e.Sync(ctx, ds, *now, false); !changed || err != nil {
		t.Fatalf("drift not repaired: %v %v", changed, err)
	}
	if got := m.ips(); len(got) != 8 || contains(got, "198.51.100.200") || !contains(got, "203.0.113.1") {
		t.Fatalf("after repair %v", got)
	}
	// An expired decision disappears from the edge.
	*now = now.Add(2 * time.Hour)
	if _, n, _ := e.Sync(ctx, ds, *now, false); n != 0 || len(m.ips()) != 0 {
		t.Fatalf("expired blocks still at the edge: %v", m.ips())
	}
}

func contains(xs []string, x string) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}

// A hand-curated list is never wiped unless ownership is taken explicitly.
func TestRefusesForeignItems(t *testing.T) {
	e, m, now := setup(t, Options{Enforce: true})
	m.items["192.0.2.50"] = "office VPN, added by hand"
	_, _, err := e.Sync(context.Background(), []core.Decision{block("203.0.113.7", *now)}, *now, false)
	if err == nil || !strings.Contains(err.Error(), "not created by abgard") || m.puts != 0 {
		t.Fatalf("foreign items: err=%v puts=%d", err, m.puts)
	}
	e2, m2, now2 := setup(t, Options{Enforce: true, TakeOwnership: true})
	m2.items["192.0.2.50"] = "office VPN"
	if _, _, err := e2.Sync(context.Background(), []core.Decision{block("203.0.113.7", *now2)}, *now2, false); err != nil {
		t.Fatal(err)
	}
	if got := m2.ips(); len(got) != 1 || got[0] != "203.0.113.7" {
		t.Fatalf("take_ownership: %v", got)
	}
}

func TestDryRunWritesNothing(t *testing.T) {
	e, m, now := setup(t, Options{Enforce: false})
	changed, _, err := e.Sync(context.Background(), []core.Decision{block("203.0.113.7", *now)}, *now, false)
	if err != nil || changed || m.puts != 0 || len(e.Last.Added) != 1 {
		t.Fatalf("dry run: changed=%v puts=%d last=%+v err=%v", changed, m.puts, e.Last, err)
	}
}

func TestKillSwitchEmptiesTheList(t *testing.T) {
	e, m, now := setup(t, Options{Enforce: true})
	ctx := context.Background()
	ds := []core.Decision{block("203.0.113.7", *now)}
	if _, _, err := e.Sync(ctx, ds, *now, false); err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.Sync(ctx, ds, *now, true); err != nil || len(m.ips()) != 0 || m.lastBody != "[]" {
		t.Fatalf("kill switch: %v %v body %s", err, m.ips(), m.lastBody)
	}
}

func TestFailuresAreReportedAndRetried(t *testing.T) {
	ctx := context.Background()
	e, m, now := setup(t, Options{Enforce: true})
	m.fail429 = 1
	if _, _, err := e.Sync(ctx, []core.Decision{block("203.0.113.7", *now)}, *now, false); err != ErrRateLimited {
		t.Fatalf("429: %v", err)
	}
	if _, _, err := e.Sync(ctx, []core.Decision{block("203.0.113.7", *now)}, *now, false); err != nil || len(m.ips()) != 1 {
		t.Fatalf("retry after 429: %v", err)
	}
	m.failOp = true
	_, _, err := e.Sync(ctx, []core.Decision{block("203.0.113.8", *now)}, *now, false)
	if err == nil || !strings.Contains(err.Error(), "list is full") {
		t.Fatalf("failed operation: %v", err)
	}
	m.failOp, m.stuck = false, true
	_, _, err = e.Sync(ctx, []core.Decision{block("203.0.113.9", *now)}, *now, false)
	if err == nil || !strings.Contains(err.Error(), "pending") {
		t.Fatalf("stuck operation: %v", err)
	}
	m.kind = "asn"
	m.stuck = false
	if _, _, err := e.Sync(ctx, nil, *now, false); err == nil || !strings.Contains(err.Error(), "not an IP list") {
		t.Fatalf("wrong list kind: %v", err)
	}
}

// Errors never contain the token or the account and list ids.
func TestErrorsHideSecrets(t *testing.T) {
	e, _, now := setup(t, Options{Enforce: true})
	e.o.Token = "wrong-token-0123456789abcdef"
	_, _, err := e.Sync(context.Background(), []core.Decision{block("203.0.113.7", *now)}, *now, false)
	if err == nil || strings.Contains(err.Error(), "wrong-token") || strings.Contains(err.Error(), acct) || strings.Contains(err.Error(), list) {
		t.Fatalf("error leaks: %v", err)
	}
}

func TestOptionsValidation(t *testing.T) {
	good := Options{AccountID: acct, ListID: list, Token: token, MaxItems: 10}
	if _, err := New(good); err != nil {
		t.Fatal(err)
	}
	for name, mod := range map[string]func(*Options){
		"bad account":   func(o *Options) { o.AccountID = "../../x" },
		"bad list":      func(o *Options) { o.ListID = "ABC" },
		"no token":      func(o *Options) { o.Token = "" },
		"http base":     func(o *Options) { o.APIBase = "http://api.cloudflare.com/client/v4" },
		"creds in base": func(o *Options) { o.APIBase = "https://u:p@api.cloudflare.com/client/v4" },
		"no max":        func(o *Options) { o.MaxItems = 0 },
	} {
		o := good
		mod(&o)
		if _, err := New(o); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestRedirectNotFollowed(t *testing.T) {
	hit := false
	target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hit = true }))
	defer target.Close()
	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	defer redir.Close()
	e, err := New(Options{AccountID: acct, ListID: list, Token: token, MaxItems: 10, APIBase: redir.URL, AllowHTTP: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.Sync(context.Background(), nil, time.Now(), false); err == nil || hit {
		t.Fatalf("redirect followed (hit=%v, err=%v): the token would go to another host", hit, err)
	}
}
