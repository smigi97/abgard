// Package notify delivers operator alerts. A bounded queue, a per-minute
// rate limit and dedupe keys keep an attacker from flooding the channel
// (alert flooding), and sending never blocks the request path.
package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/smigi97/abgard/internal/core"
	"github.com/smigi97/abgard/internal/metrics"
)

// Dispatcher queues notifications and sends them from one worker.
type Dispatcher struct {
	ch        chan core.Notification
	notifiers []core.Notifier
	perMinute int
	dedupe    time.Duration
	now       func() time.Time
	log       *slog.Logger
	m         *metrics.Registry

	mu     sync.Mutex
	sent   []time.Time          // send times in the last minute
	recent map[string]time.Time // dedupe key -> last sent
}

// NewDispatcher returns a dispatcher. Run must be started.
func NewDispatcher(notifiers []core.Notifier, perMinute int, dedupe time.Duration, log *slog.Logger, m *metrics.Registry, now func() time.Time) *Dispatcher {
	if now == nil {
		now = time.Now
	}
	m.Describe("abgard_notifications_total", "counter", "Notifications by outcome (sent, failed, dropped_full, dropped_rate, dropped_dupe).")
	return &Dispatcher{
		ch: make(chan core.Notification, 256), notifiers: notifiers, perMinute: perMinute, dedupe: dedupe,
		now: now, log: log, m: m, recent: map[string]time.Time{},
	}
}

// Send enqueues without blocking; a full queue drops the notification.
func (d *Dispatcher) Send(n core.Notification) {
	if d == nil || len(d.notifiers) == 0 {
		return
	}
	select {
	case d.ch <- n:
	default:
		d.m.Inc("abgard_notifications_total", "outcome", "dropped_full")
	}
}

// Run delivers queued notifications until ctx is done.
func (d *Dispatcher) Run(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case n := <-d.ch:
			d.deliver(ctx, n)
		}
	}
}

// admit applies dedupe and the rate limit.
func (d *Dispatcher) admit(n core.Notification) (bool, string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	now := d.now()
	if n.DedupeKey != "" {
		if t, ok := d.recent[n.DedupeKey]; ok && now.Sub(t) < d.dedupe {
			return false, "dropped_dupe"
		}
	}
	cut := now.Add(-time.Minute)
	kept := d.sent[:0]
	for _, t := range d.sent {
		if t.After(cut) {
			kept = append(kept, t)
		}
	}
	d.sent = kept
	if len(d.sent) >= d.perMinute {
		return false, "dropped_rate"
	}
	d.sent = append(d.sent, now)
	return true, ""
}

// delivered records the dedupe key after a successful send, so a failed
// alert is not suppressed as a duplicate.
func (d *Dispatcher) delivered(n core.Notification) {
	if n.DedupeKey == "" {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	now := d.now()
	d.recent[n.DedupeKey] = now
	if len(d.recent) > 10000 {
		for k, t := range d.recent {
			if now.Sub(t) >= d.dedupe {
				delete(d.recent, k)
			}
		}
	}
}

// Deliver sends synchronously (for tests and the worker).
func (d *Dispatcher) deliver(ctx context.Context, n core.Notification) {
	if ok, why := d.admit(n); !ok {
		d.m.Inc("abgard_notifications_total", "outcome", why)
		return
	}
	ok := false
	defer func() {
		if ok {
			d.delivered(n)
		}
	}()
	for _, nt := range d.notifiers {
		var err error
		for attempt := 0; attempt < 3; attempt++ {
			cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			err = nt.Notify(cctx, n)
			cancel()
			if err == nil {
				break
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Duration(attempt+1) * 500 * time.Millisecond):
			}
		}
		if err != nil {
			d.m.Inc("abgard_notifications_total", "outcome", "failed")
			d.log.Warn("notification failed", "notifier", nt.Name(), "type", n.Type, "err", err)
			continue
		}
		d.m.Inc("abgard_notifications_total", "outcome", "sent")
		ok = true
	}
}

// Webhook posts JSON to a fixed URL from config. Format "slack" sends
// {"text": ...} (Slack-compatible incoming webhooks); "json" sends the whole
// notification.
type Webhook struct {
	url          string
	format       string
	dashboardURL string
	client       *http.Client
}

// NewWebhook validates the URL. It must be https unless allowHTTP is set
// (tests, internal relays). Redirects are never followed, so the request
// cannot be bounced to another host.
func NewWebhook(rawURL, format, dashboardURL string, allowHTTP bool) (*Webhook, error) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" || u.User != nil || (u.Scheme != "https" && !(allowHTTP && u.Scheme == "http")) {
		return nil, errors.New("webhook url must be an https URL without credentials in the authority")
	}
	if format == "" {
		format = "slack"
	}
	if format != "slack" && format != "json" {
		return nil, errors.New(`webhook format must be "slack" or "json"`)
	}
	if dashboardURL != "" {
		du, err := url.Parse(dashboardURL)
		if err != nil || du.Host == "" || (du.Scheme != "https" && du.Scheme != "http") {
			return nil, errors.New("dashboard_url must be an http(s) URL")
		}
	}
	return &Webhook{url: rawURL, format: format, dashboardURL: strings.TrimRight(dashboardURL, "/"), client: &http.Client{
		Timeout:       5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

// Name implements core.Notifier.
func (w *Webhook) Name() string { return "webhook" }

// Notify implements core.Notifier.
func (w *Webhook) Notify(ctx context.Context, n core.Notification) error {
	var payload any
	link := ""
	if w.dashboardURL != "" && n.IncidentID != "" {
		link = w.dashboardURL + "/ui/incidents/" + url.PathEscape(n.IncidentID)
	}
	switch w.format {
	case "json":
		payload = map[string]any{
			"type": n.Type, "severity": n.Severity, "title": n.Title, "text": n.Text,
			"incident_id": n.IncidentID, "at": n.At.UTC().Format(time.RFC3339), "link": link,
		}
	default:
		text := "[abgard] " + slackEscape(n.Text)
		if link != "" {
			text += " <" + link + "|Open in dashboard>"
		}
		payload = map[string]string{"text": text}
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, w.url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := w.client.Do(req)
	if err != nil {
		return errors.New("webhook request failed") // the URL may hold a token: never echo it
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("webhook answered %d", resp.StatusCode)
	}
	return nil
}

// slackEscape escapes the characters Slack treats as markup.
func slackEscape(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(s)
}
