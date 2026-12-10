package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/smigi97/abgard/internal/auth"
	"github.com/smigi97/abgard/internal/core"
	"github.com/smigi97/abgard/internal/engine"
	"github.com/smigi97/abgard/internal/id"
	"github.com/smigi97/abgard/internal/ratelimit"
	"github.com/smigi97/abgard/internal/realip"
	"github.com/smigi97/abgard/internal/subject"
)

// AdminOptions configure the admin listener.
type AdminOptions struct {
	Engine  *engine.Engine
	Tokens  *auth.TokenSet
	Limiter *ratelimit.Limiter
	Clock   core.Clock
	Logger  *slog.Logger
	UI      http.Handler // dashboard, mounted at /ui/ when set
}

type admin struct{ o AdminOptions }

// parsed is a validated admin request.
type parsed struct {
	req     any
	target  string
	details map[string]string
}

// route is one admin endpoint: parse validates input without side effects,
// run performs the action after the audit record is written.
type route struct {
	scope  string
	action string
	parse  func(r *http.Request, body []byte) (parsed, error)
	run    func(ctx context.Context, w http.ResponseWriter, p parsed, actor string)
}

// adminBodyLimit bounds admin request bodies.
const adminBodyLimit = 16 << 10

// NewAdmin returns the handler for the admin listener. Every route except
// health checks needs a token with the route's scope, is rate-limited per
// peer and is written to the audit log before it runs. If the audit record
// cannot be written, nothing runs.
func NewAdmin(o AdminOptions) http.Handler {
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	a := &admin{o: o}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	mux.HandleFunc("GET /readyz", a.readyz)
	mux.Handle("GET /metrics", a.handle(route{auth.ScopeAdminRead, "", noInput, a.metrics}))
	mux.Handle("GET /v1/decisions", a.handle(route{auth.ScopeAdminRead, "decisions.list", parseLimit, a.listDecisions}))
	mux.Handle("GET /v1/decisions/{id}", a.handle(route{auth.ScopeAdminRead, "decisions.get", parseDecisionID, a.getDecision}))
	mux.Handle("POST /v1/decisions/{id}/revoke", a.handle(route{auth.ScopeAdminWrite, "decisions.revoke", parseRevoke, a.revoke}))
	mux.Handle("POST /v1/subjects/revoke", a.handle(route{auth.ScopeAdminWrite, "subjects.revoke", a.parseSubject(true, false), a.revokeSubject}))
	mux.Handle("POST /v1/explain", a.handle(route{auth.ScopeAdminRead, "explain", a.parseSubject(false, false), a.explain}))
	mux.Handle("POST /v1/allowlist", a.handle(route{auth.ScopeAdminWrite, "allowlist.add", a.parseSubject(true, true), a.allowAdd}))
	mux.Handle("DELETE /v1/allowlist", a.handle(route{auth.ScopeAdminWrite, "allowlist.remove", a.parseSubject(false, false), a.allowRemove}))
	mux.Handle("GET /v1/incidents", a.handle(route{auth.ScopeAdminRead, "incidents.list", parseIncidentList, a.listIncidents}))
	mux.Handle("GET /v1/incidents/{id}", a.handle(route{auth.ScopeAdminRead, "incidents.get", parseIncidentID, a.getIncident}))
	if o.UI != nil {
		mux.Handle("/ui/", o.UI)
		mux.Handle("GET /{$}", http.RedirectHandler("/ui/", http.StatusSeeOther))
	}
	mux.Handle("GET /v1/killswitch", a.handle(route{auth.ScopeAdminRead, "", noInput, a.killGet}))
	mux.Handle("POST /v1/killswitch", a.handle(route{auth.ScopeAdminWrite, "killswitch.set", parseKill, a.killSet}))
	return secureHeaders(mux)
}

func (a *admin) handle(rt route) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		peer, _ := realip.Peer(r)
		if !a.o.Limiter.Allow(peer.String()) {
			w.Header().Set("Retry-After", "1")
			writeError(w, http.StatusTooManyRequests, "rate limited")
			return
		}
		actor, ok := a.o.Tokens.Authenticate(r, rt.scope)
		if !ok {
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, adminBodyLimit))
		if err != nil {
			writeError(w, http.StatusRequestEntityTooLarge, "request body too large")
			return
		}
		p, err := rt.parse(r, body)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		reqID := id.New(a.o.Clock.Now())
		w.Header().Set("X-Request-Id", reqID)
		if rt.action != "" { // metrics and status reads are not audited
			err := a.o.Engine.Audit(r.Context(), core.AuditEntry{
				Actor: "admin:" + actor, Scope: rt.scope, Action: rt.action,
				Target: p.target, Details: p.details, RequestID: reqID,
			})
			if err != nil {
				a.o.Logger.Error("audit write failed; request refused", "action", rt.action, "err", err)
				writeError(w, http.StatusServiceUnavailable, "audit log unavailable; nothing was done")
				return
			}
		}
		rt.run(r.Context(), w, p, actor)
	})
}

func (a *admin) readyz(w http.ResponseWriter, r *http.Request) {
	if err := a.o.Engine.Ready(r.Context()); err != nil {
		writeError(w, http.StatusServiceUnavailable, "not ready")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func noInput(*http.Request, []byte) (parsed, error) { return parsed{}, nil }

func parseLimit(r *http.Request, _ []byte) (parsed, error) {
	limit := 100
	if s := r.URL.Query().Get("limit"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 || n > 1000 {
			return parsed{}, errors.New("limit must be 1..1000")
		}
		limit = n
	}
	return parsed{req: limit, details: map[string]string{"limit": strconv.Itoa(limit)}}, nil
}

func parseDecisionID(r *http.Request, _ []byte) (parsed, error) {
	did := r.PathValue("id")
	if !id.Valid(did) {
		return parsed{}, errors.New("invalid decision id")
	}
	return parsed{req: did, target: "decision:" + did}, nil
}

type revokeReq struct {
	ID     string
	Reason string
}

func parseRevoke(r *http.Request, body []byte) (parsed, error) {
	did := r.PathValue("id")
	var b struct {
		Reason string `json:"reason"`
	}
	if !id.Valid(did) || decode(body, &b) != nil || !validReason(b.Reason) {
		return parsed{}, errors.New("need a valid decision id and a reason of 1-500 printable characters")
	}
	return parsed{req: revokeReq{did, b.Reason}, target: "decision:" + did, details: map[string]string{"reason": b.Reason}}, nil
}

type subjectReq struct {
	Key    core.SubjectKey
	Reason string
	TTL    time.Duration
}

// parseSubject parses {"kind","value"} plus an optional reason and ttl. The
// raw value travels in the body, never in the URL, and is not audited: the
// audit log holds the hash.
func (a *admin) parseSubject(needReason, allowTTL bool) func(*http.Request, []byte) (parsed, error) {
	return func(_ *http.Request, body []byte) (parsed, error) {
		var b struct {
			Kind   string `json:"kind"`
			Value  string `json:"value"`
			Reason string `json:"reason"`
			TTL    string `json:"ttl"`
		}
		if err := decode(body, &b); err != nil {
			return parsed{}, errors.New("invalid JSON body")
		}
		k, err := a.o.Engine.SubjectKey(core.SubjectKind(b.Kind), b.Value)
		if err != nil {
			return parsed{}, errors.New("unknown subject kind or invalid value")
		}
		if needReason && !validReason(b.Reason) {
			return parsed{}, errors.New("reason must be 1-500 printable characters")
		}
		if !needReason && b.Reason != "" && !validReason(b.Reason) {
			return parsed{}, errors.New("reason must be 1-500 printable characters")
		}
		req := subjectReq{Key: k, Reason: b.Reason}
		details := map[string]string{}
		if b.Reason != "" {
			details["reason"] = b.Reason
		}
		if b.TTL != "" {
			if !allowTTL {
				return parsed{}, errors.New("ttl is not accepted here")
			}
			ttl, err := time.ParseDuration(b.TTL)
			if err != nil || ttl <= 0 || ttl > 365*24*time.Hour {
				return parsed{}, errors.New("ttl must be a duration up to 8760h")
			}
			req.TTL = ttl
			details["ttl"] = ttl.String()
		}
		return parsed{req: req, target: k.String(), details: details}, nil
	}
}

func parseKill(_ *http.Request, body []byte) (parsed, error) {
	var b struct {
		On     *bool  `json:"on"`
		Reason string `json:"reason"`
	}
	if decode(body, &b) != nil || b.On == nil || !validReason(b.Reason) {
		return parsed{}, errors.New("need on (true or false) and a reason")
	}
	return parsed{req: *b.On, target: "kill_switch", details: map[string]string{"on": strconv.FormatBool(*b.On), "reason": b.Reason}}, nil
}

func (a *admin) metrics(_ context.Context, w http.ResponseWriter, _ parsed, _ string) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4")
	_ = a.o.Engine.Metrics().Write(w)
}

func (a *admin) listDecisions(ctx context.Context, w http.ResponseWriter, p parsed, _ string) {
	ds, err := a.o.Engine.ActiveDecisions(ctx, p.req.(int))
	if err != nil {
		a.fail(w, err)
		return
	}
	out := make([]DecisionView, 0, len(ds))
	for _, d := range ds {
		out = append(out, viewDecision(d))
	}
	writeJSON(w, http.StatusOK, map[string]any{"decisions": out})
}

func (a *admin) getDecision(ctx context.Context, w http.ResponseWriter, p parsed, _ string) {
	d, err := a.o.Engine.GetDecision(ctx, p.req.(string))
	if err != nil {
		a.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, viewDecision(d))
}

func (a *admin) revoke(ctx context.Context, w http.ResponseWriter, p parsed, actor string) {
	req := p.req.(revokeReq)
	d, err := a.o.Engine.Revoke(ctx, req.ID, "admin:"+actor)
	if err != nil && d.ID == "" {
		a.fail(w, err)
		return
	}
	if err != nil {
		a.o.Logger.Warn("decision revoked, cache refresh failed", "decision", req.ID, "err", err)
	}
	writeJSON(w, http.StatusOK, viewDecision(d))
}

func (a *admin) revokeSubject(ctx context.Context, w http.ResponseWriter, p parsed, actor string) {
	req := p.req.(subjectReq)
	n, err := a.o.Engine.RevokeSubject(ctx, req.Key, "admin:"+actor)
	if err != nil {
		a.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"subject": req.Key.String(), "revoked": n})
}

func (a *admin) explain(ctx context.Context, w http.ResponseWriter, p parsed, _ string) {
	x, err := a.o.Engine.Explain(ctx, p.req.(subjectReq).Key, 200)
	if err != nil {
		a.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, viewExplanation(x))
}

func (a *admin) allowAdd(ctx context.Context, w http.ResponseWriter, p parsed, actor string) {
	req := p.req.(subjectReq)
	if err := a.o.Engine.AllowAdd(ctx, req.Key, req.Reason, "admin:"+actor, req.TTL); err != nil {
		a.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"subject": req.Key.String(), "status": "allowlisted"})
}

func (a *admin) allowRemove(ctx context.Context, w http.ResponseWriter, p parsed, _ string) {
	req := p.req.(subjectReq)
	if err := a.o.Engine.AllowRemove(ctx, req.Key); err != nil {
		a.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"subject": req.Key.String(), "status": "removed"})
}

func (a *admin) killGet(_ context.Context, w http.ResponseWriter, _ parsed, _ string) {
	writeJSON(w, http.StatusOK, map[string]bool{"kill_switch": a.o.Engine.KillSwitch()})
}

func (a *admin) killSet(ctx context.Context, w http.ResponseWriter, p parsed, _ string) {
	on := p.req.(bool)
	if err := a.o.Engine.SetKillSwitch(ctx, on); err != nil {
		a.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"kill_switch": on})
}

type incidentListReq struct {
	Status string
	Limit  int
}

func parseIncidentList(r *http.Request, _ []byte) (parsed, error) {
	p, err := parseLimit(r, nil)
	if err != nil {
		return p, err
	}
	st := r.URL.Query().Get("status")
	if st != "" && st != core.IncidentOpen && st != core.IncidentClosed {
		return parsed{}, errors.New("status must be open or closed")
	}
	p.req = incidentListReq{Status: st, Limit: p.req.(int)}
	p.details["status"] = st
	return p, nil
}

func parseIncidentID(r *http.Request, _ []byte) (parsed, error) {
	iid := r.PathValue("id")
	if !id.Valid(iid) {
		return parsed{}, errors.New("invalid incident id")
	}
	return parsed{req: iid, target: "incident:" + iid}, nil
}

func (a *admin) listIncidents(ctx context.Context, w http.ResponseWriter, p parsed, _ string) {
	req := p.req.(incidentListReq)
	incs, err := a.o.Engine.ListIncidents(ctx, req.Status, req.Limit)
	if err != nil {
		a.fail(w, err)
		return
	}
	out := make([]IncidentView, 0, len(incs))
	for _, in := range incs {
		out = append(out, viewIncident(in))
	}
	writeJSON(w, http.StatusOK, map[string]any{"incidents": out})
}

func (a *admin) getIncident(ctx context.Context, w http.ResponseWriter, p parsed, _ string) {
	in, err := a.o.Engine.GetIncident(ctx, p.req.(string))
	if err != nil {
		a.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, viewIncident(in))
}

func (a *admin) fail(w http.ResponseWriter, err error) {
	if errors.Is(err, core.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not found")
		return
	}
	a.o.Logger.Error("admin request failed", "err", err)
	writeError(w, http.StatusServiceUnavailable, "temporarily unavailable")
}

func decode(body []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if dec.More() {
		return errors.New("trailing data")
	}
	return nil
}

func validReason(s string) bool {
	return len(s) >= 1 && len(s) <= 500 && subject.CheckText(s) == nil
}
