// Package httpapi serves the ingest and check API and the admin API.
package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"time"

	"github.com/smigi97/abgard/internal/auth"
	"github.com/smigi97/abgard/internal/core"
	"github.com/smigi97/abgard/internal/engine"
	"github.com/smigi97/abgard/internal/normalize"
	"github.com/smigi97/abgard/internal/ratelimit"
	"github.com/smigi97/abgard/internal/realip"
	"github.com/smigi97/abgard/internal/subject"
)

// Source is the runtime view of a configured source.
type Source struct {
	Name    string
	Attests []core.SubjectKind
	Limiter *ratelimit.Limiter
}

// APIOptions configure the API listener.
type APIOptions struct {
	Engine        *engine.Engine
	Verifier      *auth.Verifier
	Tokens        *auth.TokenSet
	Hasher        *subject.Hasher
	Sources       map[string]Source // by source name
	MaxBodyBytes  int64
	CheckEnforce  bool
	AuthEnforce   bool
	AuthIPHeader  string           // header nginx sets from $remote_addr
	Resolver      *realip.Resolver // trusted proxies (nginx)
	MaxCheckKinds int
	MaxInFlight   int // concurrent checks; overflow answers allow
	Clock         core.Clock
	Logger        *slog.Logger
}

type api struct {
	o        APIOptions
	inflight chan struct{}
}

// NewAPI returns the handler for the API listener.
func NewAPI(o APIOptions) http.Handler {
	if o.MaxCheckKinds == 0 {
		o.MaxCheckKinds = 4
	}
	if o.MaxInFlight == 0 {
		o.MaxInFlight = 1024
	}
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	a := &api{o: o, inflight: make(chan struct{}, o.MaxInFlight)}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/events", a.events)
	mux.HandleFunc("GET /v1/check", a.check)
	mux.HandleFunc("GET /v1/auth", a.auth)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	return secureHeaders(mux)
}

func (a *api) events(w http.ResponseWriter, r *http.Request) {
	m := a.o.Engine.Metrics()
	r.Body = http.MaxBytesReader(w, r.Body, a.o.MaxBodyBytes)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		m.Inc("abgard_ingest_rejected_total", "reason", "too_large")
		writeError(w, http.StatusRequestEntityTooLarge, "request body too large")
		return
	}
	key, err := a.o.Verifier.Verify(r.Context(), r, body)
	if err != nil {
		if errors.Is(err, core.ErrUnavailable) {
			m.Inc("abgard_ingest_rejected_total", "reason", "replay_cache_unavailable")
			a.o.Logger.Error("ingest refused: replay cache unavailable", "err", err)
			writeError(w, http.StatusServiceUnavailable, "temporarily unavailable")
			return
		}
		m.Inc("abgard_ingest_rejected_total", "reason", "unauthorized")
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	src, ok := a.o.Sources[key.Source]
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if !src.Limiter.Allow(src.Name) {
		m.Inc("abgard_ingest_rejected_total", "reason", "rate_limited")
		w.Header().Set("Retry-After", "1")
		writeError(w, http.StatusTooManyRequests, "rate limited")
		return
	}
	res, err := a.o.Engine.Ingest(r.Context(), core.RawFact{
		Source:     src.Name,
		Attests:    src.Attests,
		Body:       body,
		ReceivedAt: a.o.Clock.Now(),
	})
	switch {
	case errors.Is(err, normalize.ErrInvalid):
		m.Inc("abgard_ingest_rejected_total", "reason", "invalid")
		writeError(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, core.ErrUnavailable):
		m.Inc("abgard_ingest_rejected_total", "reason", "unavailable")
		a.o.Logger.Error("ingest failed", "source", src.Name, "err", err)
		writeError(w, http.StatusServiceUnavailable, "temporarily unavailable")
	case err != nil:
		a.o.Logger.Error("ingest failed", "source", src.Name, "err", err)
		writeError(w, http.StatusInternalServerError, "internal error")
	default:
		writeJSON(w, http.StatusAccepted, map[string]int{"accepted": res.Accepted})
	}
}

// CheckResponse is the /v1/check answer. It never carries the reason or
// evidence of a decision.
type CheckResponse struct {
	Action string     `json:"action"`
	Until  *time.Time `json:"until,omitempty"`
	DryRun bool       `json:"dry_run,omitempty"`
	Would  string     `json:"would,omitempty"`
}

func (a *api) check(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.o.Tokens.Authenticate(r, auth.ScopeCheck); !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	select {
	case a.inflight <- struct{}{}:
		defer func() { <-a.inflight }()
	default:
		a.o.Engine.Metrics().Inc("abgard_fail_open_total", "reason", "saturated")
		writeJSON(w, http.StatusOK, CheckResponse{Action: "allow"})
		return
	}
	q := r.URL.Query()
	if len(q) == 0 || len(q) > a.o.MaxCheckKinds {
		writeError(w, http.StatusBadRequest, "give 1 to 4 subjects as kind=value parameters")
		return
	}
	keys := make([]core.SubjectKey, 0, len(q))
	for kind, vals := range q {
		k := core.SubjectKind(kind)
		if !a.o.Hasher.Known(k) || len(vals) != 1 {
			writeError(w, http.StatusBadRequest, "unknown or repeated subject kind")
			return
		}
		n, err := a.o.Hasher.Normalize(k, vals[0])
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid subject value")
			return
		}
		keys = append(keys, core.SubjectKey{Kind: k, Hash: a.o.Hasher.Hash(k, n)})
	}
	ctx, cancel := context.WithTimeout(r.Context(), time.Second)
	defer cancel()
	ans := a.o.Engine.Check(ctx, keys, a.o.CheckEnforce)
	writeJSON(w, http.StatusOK, toCheckResponse(ans))
}

// Response headers of the auth_request responder.
const (
	HeaderAction = "X-Abgard-Action" // throttle | block | challenge
	HeaderWould  = "X-Abgard-Would"  // what dry-run would have done
)

// auth answers nginx auth_request subrequests: 204 allow, 403 deny with the
// action in X-Abgard-Action (nginx maps throttle to 429). nginx only passes
// 2xx, 401 and 403 through; anything else is an error that the documented
// nginx config turns into allow (fail open).
//
// A caller that is not a trusted proxy or lacks the check token gets 503,
// not 401/403: a misconfiguration must fail open and alert, not block the
// whole site. Such a caller still learns nothing and changes nothing.
func (a *api) auth(w http.ResponseWriter, r *http.Request) {
	m := a.o.Engine.Metrics()
	ip, ok := a.o.Resolver.TrustedHeaderIP(r, a.o.AuthIPHeader)
	_, tokOK := a.o.Tokens.Authenticate(r, auth.ScopeCheck)
	if !ok || !tokOK {
		m.Inc("abgard_auth_misconfigured_total")
		m.Inc("abgard_fail_open_total", "reason", "auth_request_misconfigured")
		a.o.Logger.Error("auth_request refused: caller is not a trusted proxy, lacks the check token, or sent no client IP header")
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	select {
	case a.inflight <- struct{}{}:
		defer func() { <-a.inflight }()
	default:
		m.Inc("abgard_fail_open_total", "reason", "saturated")
		w.WriteHeader(http.StatusNoContent)
		return
	}
	n, err := subject.NormalizeIP(ip.String())
	if err != nil {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	key := core.SubjectKey{Kind: "ip", Hash: a.o.Hasher.Hash("ip", n)}
	ctx, cancel := context.WithTimeout(r.Context(), time.Second)
	defer cancel()
	ans := a.o.Engine.Check(ctx, []core.SubjectKey{key}, a.o.AuthEnforce)
	w.Header().Set("Cache-Control", "no-store")
	switch ans.Action {
	case core.ActionThrottle, core.ActionBlock:
		w.Header().Set(HeaderAction, ans.Action.String())
		w.WriteHeader(http.StatusForbidden)
		return
	case core.ActionChallenge:
		w.Header().Set(HeaderAction, "challenge") // passed to the app, which runs the challenge
	}
	if ans.Would != core.ActionAllow {
		w.Header().Set(HeaderWould, ans.Would.String())
	}
	w.WriteHeader(http.StatusNoContent)
}

func toCheckResponse(ans engine.Answer) CheckResponse {
	resp := CheckResponse{Action: ans.Action.String()}
	if ans.Action != core.ActionAllow {
		u := ans.Until
		resp.Until = &u
	}
	if ans.Would != core.ActionAllow {
		resp.DryRun = true
		resp.Would = ans.Would.String()
	}
	return resp
}

func secureHeaders(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-store")
		h.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
