// Package dashboard is a small server-rendered UI on the admin listener:
// active decisions, incidents, top subjects, explain, and the revoke and
// allowlist actions. No JavaScript, a strict CSP, session cookies with a
// CSRF token on every form, and an audit record for every page and action.
package dashboard

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"errors"
	"html/template"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/smigi97/abgard/internal/auth"
	"github.com/smigi97/abgard/internal/core"
	"github.com/smigi97/abgard/internal/engine"
	"github.com/smigi97/abgard/internal/id"
	"github.com/smigi97/abgard/internal/ratelimit"
	"github.com/smigi97/abgard/internal/realip"
	"github.com/smigi97/abgard/internal/subject"
)

//go:embed templates/*.html static/style.css
var files embed.FS

const cookieName = "abgard_session"

// Options configure the dashboard.
type Options struct {
	Engine       *engine.Engine
	Tokens       *auth.TokenSet
	Limiter      *ratelimit.Limiter // per peer, shared with the admin API
	Clock        core.Clock
	Logger       *slog.Logger
	SecureCookie bool
	SessionTTL   time.Duration
	IdleTimeout  time.Duration
	SubjectKinds []string
}

type session struct {
	actor   string
	scopes  map[string]bool
	csrf    string
	created time.Time
	seen    time.Time
}

// Dashboard serves /ui/.
type Dashboard struct {
	o        Options
	tmpl     *template.Template
	mu       sync.Mutex
	sessions map[string]*session
}

// New parses the embedded templates.
func New(o Options) (*Dashboard, error) {
	t, err := template.New("").Funcs(template.FuncMap{
		"ts":    func(t time.Time) string { return t.UTC().Format("2006-01-02 15:04:05Z") },
		"short": func(k core.SubjectKey) string { return string(k.Kind) + ":" + k.Hash.Short() },
		// dict passes the page data plus a row list to the shared table.
		"dict": func(page map[string]any, rows []core.Decision) map[string]any {
			return map[string]any{"Rows": rows, "CSRF": page["CSRF"], "CanWrite": page["CanWrite"]}
		},
	}).ParseFS(files, "templates/*.html")
	if err != nil {
		return nil, err
	}
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	return &Dashboard{o: o, tmpl: t, sessions: map[string]*session{}}, nil
}

// Handler returns the /ui/ routes.
func (d *Dashboard) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /ui/static/style.css", d.style)
	mux.HandleFunc("GET /ui/login", d.loginForm)
	mux.HandleFunc("POST /ui/login", d.login)
	mux.Handle("POST /ui/logout", d.page(auth.ScopeAdminRead, "ui.logout", true, d.logout))
	mux.Handle("GET /ui/{$}", d.page(auth.ScopeAdminRead, "ui.overview", false, d.overview))
	mux.Handle("GET /ui/decisions", d.page(auth.ScopeAdminRead, "ui.decisions", false, d.decisions))
	mux.Handle("GET /ui/incidents", d.page(auth.ScopeAdminRead, "ui.incidents", false, d.incidents))
	mux.Handle("GET /ui/incidents/{id}", d.page(auth.ScopeAdminRead, "ui.incident", false, d.incident))
	mux.Handle("GET /ui/explain", d.page(auth.ScopeAdminRead, "ui.explain.form", false, d.explainForm))
	mux.Handle("POST /ui/explain", d.page(auth.ScopeAdminRead, "ui.explain", true, d.explain))
	mux.Handle("POST /ui/decisions/{id}/revoke", d.page(auth.ScopeAdminWrite, "ui.decisions.revoke", true, d.revoke))
	mux.Handle("POST /ui/allowlist", d.page(auth.ScopeAdminWrite, "ui.allowlist.add", true, d.allowAdd))
	return headers(mux)
}

func headers(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hd := w.Header()
		hd.Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
		hd.Set("X-Frame-Options", "DENY")
		hd.Set("X-Content-Type-Options", "nosniff")
		hd.Set("Referrer-Policy", "no-referrer")
		hd.Set("Cache-Control", "no-store")
		h.ServeHTTP(w, r)
	})
}

func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic("crypto/rand failed")
	}
	return hex.EncodeToString(b)
}

// sessionFor returns the live session for the request, enforcing absolute
// and idle expiry.
func (d *Dashboard) sessionFor(r *http.Request) (*session, string) {
	c, err := r.Cookie(cookieName)
	if err != nil || len(c.Value) != 64 {
		return nil, ""
	}
	now := d.o.Clock.Now()
	d.mu.Lock()
	defer d.mu.Unlock()
	s, ok := d.sessions[c.Value]
	if !ok {
		return nil, ""
	}
	if now.Sub(s.created) > d.o.SessionTTL || now.Sub(s.seen) > d.o.IdleTimeout {
		delete(d.sessions, c.Value)
		return nil, ""
	}
	s.seen = now
	return s, c.Value
}

func (d *Dashboard) setCookie(w http.ResponseWriter, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name: cookieName, Value: value, Path: "/ui", MaxAge: maxAge,
		HttpOnly: true, Secure: d.o.SecureCookie, SameSite: http.SameSiteStrictMode,
	})
}

type pageFunc func(w http.ResponseWriter, r *http.Request, s *session, reqID string) (target string, details map[string]string, render func())

// page wraps a handler: rate limit, session, scope, CSRF and same-origin
// checks for POST, then an audit record before the page renders or the
// action runs. If the audit record cannot be written, nothing happens.
func (d *Dashboard) page(scope, action string, isPost bool, f pageFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		peer, _ := realip.Peer(r)
		if !d.o.Limiter.Allow(peer.String()) {
			http.Error(w, "rate limited", http.StatusTooManyRequests)
			return
		}
		s, _ := d.sessionFor(r)
		if s == nil {
			http.Redirect(w, r, "/ui/login", http.StatusSeeOther)
			return
		}
		if !s.scopes[scope] {
			http.Error(w, "your token does not have the "+scope+" scope", http.StatusForbidden)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
		if isPost {
			if err := r.ParseForm(); err != nil {
				http.Error(w, "bad form", http.StatusBadRequest)
				return
			}
			if !sameOrigin(r) || subtle.ConstantTimeCompare([]byte(r.PostFormValue("csrf")), []byte(s.csrf)) != 1 {
				http.Error(w, "invalid or missing CSRF token", http.StatusForbidden)
				return
			}
		}
		reqID := id.New(d.o.Clock.Now())
		target, details, render := f(w, r, s, reqID)
		if render == nil {
			return // f already answered (bad input)
		}
		err := d.o.Engine.Audit(r.Context(), core.AuditEntry{
			Actor: s.actor, Scope: scope, Action: action, Target: target, Details: details, RequestID: reqID,
		})
		if err != nil {
			d.o.Logger.Error("audit write failed; dashboard request refused", "action", action, "err", err)
			http.Error(w, "audit log unavailable; nothing was done", http.StatusServiceUnavailable)
			return
		}
		render()
	})
}

// sameOrigin rejects cross-site POSTs when the browser sends Origin or
// Sec-Fetch-Site (defence in depth on top of SameSite and the CSRF token).
func sameOrigin(r *http.Request) bool {
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" {
		return false
	}
	if o := r.Header.Get("Origin"); o != "" {
		u, err := url.Parse(o)
		if err != nil || u.Host != r.Host {
			return false
		}
	}
	return true
}

func (d *Dashboard) render(w http.ResponseWriter, name string, s *session, data map[string]any) {
	if data == nil {
		data = map[string]any{}
	}
	if s != nil {
		data["Actor"], data["CSRF"], data["CanWrite"] = s.actor, s.csrf, s.scopes[auth.ScopeAdminWrite]
	}
	data["Kinds"] = d.o.SubjectKinds
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := d.tmpl.ExecuteTemplate(w, name, data); err != nil {
		d.o.Logger.Error("template failed", "template", name, "err", err)
	}
}

func (d *Dashboard) style(w http.ResponseWriter, _ *http.Request) {
	b, _ := files.ReadFile("static/style.css")
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	_, _ = w.Write(b)
}

func (d *Dashboard) loginForm(w http.ResponseWriter, r *http.Request) {
	d.render(w, "login.html", nil, map[string]any{"Error": r.URL.Query().Get("e") != ""})
}

// login exchanges an admin token for a session. Failures are rate-limited
// per peer and audited.
func (d *Dashboard) login(w http.ResponseWriter, r *http.Request) {
	peer, _ := realip.Peer(r)
	if !d.o.Limiter.Allow(peer.String()) {
		http.Error(w, "rate limited", http.StatusTooManyRequests)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4<<10)
	if err := r.ParseForm(); err != nil || !sameOrigin(r) {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	name, scopes, ok := d.o.Tokens.Lookup(strings.TrimSpace(r.PostFormValue("token")))
	sc := map[string]bool{}
	for _, s := range scopes {
		sc[s] = true
	}
	reqID := id.New(d.o.Clock.Now())
	if !ok || !sc[auth.ScopeAdminRead] {
		_ = d.o.Engine.Audit(r.Context(), core.AuditEntry{Actor: "anonymous", Scope: "", Action: "ui.login.failed",
			Details: map[string]string{"peer": peer.String()}, RequestID: reqID})
		http.Redirect(w, r, "/ui/login?e=1", http.StatusSeeOther)
		return
	}
	if err := d.o.Engine.Audit(r.Context(), core.AuditEntry{Actor: "admin:" + name, Scope: auth.ScopeAdminRead,
		Action: "ui.login", Details: map[string]string{"peer": peer.String()}, RequestID: reqID}); err != nil {
		http.Error(w, "audit log unavailable", http.StatusServiceUnavailable)
		return
	}
	sid, now := randomHex(32), d.o.Clock.Now()
	d.mu.Lock()
	// Drop expired sessions so the table stays small.
	for k, s := range d.sessions {
		if now.Sub(s.created) > d.o.SessionTTL || now.Sub(s.seen) > d.o.IdleTimeout {
			delete(d.sessions, k)
		}
	}
	d.sessions[sid] = &session{actor: "admin:" + name, scopes: sc, csrf: randomHex(32), created: now, seen: now}
	d.mu.Unlock()
	d.setCookie(w, sid, int(d.o.SessionTTL.Seconds()))
	http.Redirect(w, r, "/ui/", http.StatusSeeOther)
}

func (d *Dashboard) logout(w http.ResponseWriter, r *http.Request, _ *session, _ string) (string, map[string]string, func()) {
	return "", nil, func() {
		if _, sid := d.sessionFor(r); sid != "" {
			d.mu.Lock()
			delete(d.sessions, sid)
			d.mu.Unlock()
		}
		d.setCookie(w, "", -1)
		http.Redirect(w, r, "/ui/login", http.StatusSeeOther)
	}
}

func (d *Dashboard) fail(w http.ResponseWriter, err error) {
	if errors.Is(err, core.ErrNotFound) {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	d.o.Logger.Error("dashboard request failed", "err", err)
	http.Error(w, "temporarily unavailable", http.StatusServiceUnavailable)
}

func (d *Dashboard) overview(w http.ResponseWriter, r *http.Request, s *session, _ string) (string, map[string]string, func()) {
	return "", nil, func() {
		ctx := r.Context()
		ds, err1 := d.o.Engine.ActiveDecisions(ctx, 10000)
		incs, err2 := d.o.Engine.ListIncidents(ctx, core.IncidentOpen, 10)
		top, err3 := d.o.Engine.TopSubjects(ctx, 24*time.Hour, 10)
		if err := errors.Join(err1, err2, err3); err != nil {
			d.fail(w, err)
			return
		}
		counts := map[string]int{}
		for _, x := range ds {
			counts[x.Action.String()+"/"+x.Mode.String()]++
		}
		d.render(w, "overview.html", s, map[string]any{
			"Counts": counts, "Incidents": incs, "Top": top, "KillSwitch": d.o.Engine.KillSwitch(), "Active": len(ds),
		})
	}
}

func (d *Dashboard) decisions(w http.ResponseWriter, r *http.Request, s *session, _ string) (string, map[string]string, func()) {
	return "", nil, func() {
		ds, err := d.o.Engine.ActiveDecisions(r.Context(), 500)
		if err != nil {
			d.fail(w, err)
			return
		}
		d.render(w, "decisions.html", s, map[string]any{"Decisions": ds})
	}
}

func (d *Dashboard) incidents(w http.ResponseWriter, r *http.Request, s *session, _ string) (string, map[string]string, func()) {
	status := r.URL.Query().Get("status")
	if status != core.IncidentOpen && status != core.IncidentClosed {
		status = ""
	}
	return "", map[string]string{"status": status}, func() {
		incs, err := d.o.Engine.ListIncidents(r.Context(), status, 200)
		if err != nil {
			d.fail(w, err)
			return
		}
		d.render(w, "incidents.html", s, map[string]any{"Incidents": incs, "Status": status})
	}
}

func (d *Dashboard) incident(w http.ResponseWriter, r *http.Request, s *session, _ string) (string, map[string]string, func()) {
	iid := r.PathValue("id")
	if !id.Valid(iid) {
		http.Error(w, "invalid incident id", http.StatusBadRequest)
		return "", nil, nil
	}
	return "incident:" + iid, nil, func() {
		in, err := d.o.Engine.GetIncident(r.Context(), iid)
		if err != nil {
			d.fail(w, err)
			return
		}
		d.render(w, "incident.html", s, map[string]any{"I": in})
	}
}

func (d *Dashboard) explainForm(w http.ResponseWriter, _ *http.Request, s *session, _ string) (string, map[string]string, func()) {
	return "", nil, func() { d.render(w, "explain.html", s, nil) }
}

// explain takes the value in a POST body, never in the URL, so it stays out
// of access logs and browser history.
func (d *Dashboard) explain(w http.ResponseWriter, r *http.Request, s *session, _ string) (string, map[string]string, func()) {
	k, err := d.o.Engine.SubjectKey(core.SubjectKind(r.PostFormValue("kind")), r.PostFormValue("value"))
	if err != nil {
		http.Error(w, "unknown kind or invalid value", http.StatusBadRequest)
		return "", nil, nil
	}
	return k.String(), nil, func() {
		x, err := d.o.Engine.Explain(r.Context(), k, 200)
		if err != nil {
			d.fail(w, err)
			return
		}
		d.render(w, "explain.html", s, map[string]any{"X": x, "Asked": true})
	}
}

func validReason(s string) bool {
	return len(s) >= 1 && len(s) <= 500 && subject.CheckText(s) == nil
}

func (d *Dashboard) revoke(w http.ResponseWriter, r *http.Request, s *session, _ string) (string, map[string]string, func()) {
	did, reason := r.PathValue("id"), strings.TrimSpace(r.PostFormValue("reason"))
	if !id.Valid(did) || !validReason(reason) {
		http.Error(w, "a decision id and a reason (1-500 printable characters) are required", http.StatusBadRequest)
		return "", nil, nil
	}
	return "decision:" + did, map[string]string{"reason": reason}, func() {
		if _, err := d.o.Engine.Revoke(r.Context(), did, s.actor); err != nil && !strings.Contains(err.Error(), "cache refresh failed") {
			d.fail(w, err)
			return
		}
		http.Redirect(w, r, "/ui/decisions", http.StatusSeeOther)
	}
}

func (d *Dashboard) allowAdd(w http.ResponseWriter, r *http.Request, s *session, _ string) (string, map[string]string, func()) {
	k, err := d.o.Engine.SubjectKey(core.SubjectKind(r.PostFormValue("kind")), r.PostFormValue("value"))
	reason := strings.TrimSpace(r.PostFormValue("reason"))
	var ttl time.Duration
	if t := r.PostFormValue("ttl_hours"); t != "" {
		h, perr := strconv.Atoi(t)
		if perr != nil || h < 1 || h > 8760 {
			err = errors.New("bad ttl")
		}
		ttl = time.Duration(h) * time.Hour
	}
	if err != nil || !validReason(reason) {
		http.Error(w, "a known kind, a valid value, a reason and an optional ttl of 1-8760 hours are required", http.StatusBadRequest)
		return "", nil, nil
	}
	return k.String(), map[string]string{"reason": reason, "ttl": ttl.String()}, func() {
		if err := d.o.Engine.AllowAdd(r.Context(), k, reason, s.actor, ttl); err != nil {
			d.fail(w, err)
			return
		}
		http.Redirect(w, r, "/ui/", http.StatusSeeOther)
	}
}

// Sessions returns the number of live sessions (for tests).
func (d *Dashboard) Sessions(context.Context) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.sessions)
}
