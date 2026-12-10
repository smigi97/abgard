package notify

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/smigi97/abgard/internal/core"
	"github.com/smigi97/abgard/internal/metrics"
)

type recorder struct {
	mu   sync.Mutex
	got  []string
	code int
}

func (r *recorder) server(t *testing.T) *httptest.Server {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		b, _ := io.ReadAll(req.Body)
		r.mu.Lock()
		r.got = append(r.got, string(b))
		code := r.code
		r.mu.Unlock()
		if code == 0 {
			code = 200
		}
		w.WriteHeader(code)
	}))
	t.Cleanup(s.Close)
	return s
}

func TestWebhookURLRules(t *testing.T) {
	for _, bad := range []string{"http://hooks.example.com/x", "ftp://x/y", "https://user:pw@hooks.example.com/x", "not a url", ""} {
		if _, err := NewWebhook(bad, "slack", "", false); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	if _, err := NewWebhook("https://hooks.example.com/services/x", "slack", "", false); err != nil {
		t.Fatal(err)
	}
	if _, err := NewWebhook("https://hooks.example.com/x", "xml", "", false); err == nil {
		t.Fatal("unknown format accepted")
	}
}

func TestSlackPayloadEscapesAndLinks(t *testing.T) {
	r := &recorder{}
	s := r.server(t)
	w, err := NewWebhook(s.URL, "slack", "https://abgard.internal", true)
	if err != nil {
		t.Fatal(err)
	}
	err = w.Notify(context.Background(), core.Notification{Text: "x <!channel> & y", IncidentID: "01a2"})
	if err != nil {
		t.Fatal(err)
	}
	var p map[string]string
	_ = json.Unmarshal([]byte(r.got[0]), &p)
	if strings.Contains(p["text"], "<!channel>") || !strings.Contains(p["text"], "&lt;!channel&gt; &amp; y") {
		t.Fatalf("not escaped: %q", p["text"])
	}
	if !strings.Contains(p["text"], "<https://abgard.internal/ui/incidents/01a2|Open in dashboard>") {
		t.Fatalf("no link: %q", p["text"])
	}
}

func TestWebhookDoesNotFollowRedirects(t *testing.T) {
	hit := false
	target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hit = true }))
	defer target.Close()
	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
	}))
	defer redirector.Close()
	w, _ := NewWebhook(redirector.URL, "json", "", true)
	if err := w.Notify(context.Background(), core.Notification{Text: "x"}); err == nil {
		t.Fatal("a redirect counted as success")
	}
	if hit {
		t.Fatal("redirect was followed")
	}
}

// Alert flooding: dedupe and the per-minute limit cap what reaches the channel.
func TestDispatcherLimits(t *testing.T) {
	r := &recorder{}
	s := r.server(t)
	w, _ := NewWebhook(s.URL, "json", "", true)
	m := metrics.New()
	now := time.Unix(1_800_000_000, 0)
	d := NewDispatcher([]core.Notifier{w}, 3, 10*time.Minute, slog.New(slog.NewTextHandler(io.Discard, nil)), m, func() time.Time { return now })
	ctx := context.Background()
	d.deliver(ctx, core.Notification{Text: "a", DedupeKey: "k1"})
	d.deliver(ctx, core.Notification{Text: "a again", DedupeKey: "k1"})
	for i := 0; i < 10; i++ {
		d.deliver(ctx, core.Notification{Text: "flood", DedupeKey: "f" + string(rune('a'+i))})
	}
	if len(r.got) != 3 {
		t.Fatalf("sent %d, want 3 (1 + 2 under the rate limit)", len(r.got))
	}
	if m.Get("abgard_notifications_total", "outcome", "dropped_dupe") != 1 || m.Get("abgard_notifications_total", "outcome", "dropped_rate") != 8 {
		t.Fatal("drops not counted")
	}
	now = now.Add(61 * time.Second)
	d.deliver(ctx, core.Notification{Text: "later", DedupeKey: "k2"})
	if len(r.got) != 4 {
		t.Fatal("rate limit did not reset after a minute")
	}
	// Send never blocks, even with nobody draining the queue.
	done := make(chan struct{})
	go func() {
		for i := 0; i < 1000; i++ {
			d.Send(core.Notification{Text: "x"})
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Send blocked")
	}
}

func TestWebhookErrorHidesURL(t *testing.T) {
	w, _ := NewWebhook("https://127.0.0.1:1/services/T000/B000/SECRETTOKEN", "slack", "", false)
	err := w.Notify(context.Background(), core.Notification{Text: "x"})
	if err == nil || strings.Contains(err.Error(), "SECRETTOKEN") {
		t.Fatalf("error leaks the webhook URL: %v", err)
	}
}

// A failed alert is not recorded as sent, so the same alert can go out later.
func TestFailedDeliveryIsNotDeduped(t *testing.T) {
	r := &recorder{code: 500}
	s := r.server(t)
	w, _ := NewWebhook(s.URL, "json", "", true)
	d := NewDispatcher([]core.Notifier{w}, 100, time.Hour, slog.New(slog.NewTextHandler(io.Discard, nil)), metrics.New(), nil)
	d.deliver(context.Background(), core.Notification{Text: "x", DedupeKey: "k"})
	r.mu.Lock()
	r.code = 200
	r.mu.Unlock()
	before := len(r.got)
	d.deliver(context.Background(), core.Notification{Text: "x", DedupeKey: "k"})
	if len(r.got) != before+1 {
		t.Fatal("alert suppressed as a duplicate after a failed delivery")
	}
}
