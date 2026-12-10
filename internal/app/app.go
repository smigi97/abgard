// Package app wires configuration, adapters and servers together.
package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/smigi97/abgard/internal/auth"
	rediscache "github.com/smigi97/abgard/internal/cache/redis"
	"github.com/smigi97/abgard/internal/clock"
	"github.com/smigi97/abgard/internal/config"
	"github.com/smigi97/abgard/internal/core"
	"github.com/smigi97/abgard/internal/dashboard"
	"github.com/smigi97/abgard/internal/detect"
	"github.com/smigi97/abgard/internal/enforce/cloudflare"
	"github.com/smigi97/abgard/internal/enforce/denyfile"
	"github.com/smigi97/abgard/internal/engine"
	"github.com/smigi97/abgard/internal/httpapi"
	"github.com/smigi97/abgard/internal/id"
	"github.com/smigi97/abgard/internal/metrics"
	"github.com/smigi97/abgard/internal/normalize"
	"github.com/smigi97/abgard/internal/notify"
	"github.com/smigi97/abgard/internal/ratelimit"
	"github.com/smigi97/abgard/internal/realip"
	"github.com/smigi97/abgard/internal/store/postgres"
	"github.com/smigi97/abgard/internal/subject"
	"github.com/smigi97/abgard/migrations"
)

// NewLogger returns a JSON logger that redacts attributes whose names
// suggest secrets, as a second line of defence.
func NewLogger(w io.Writer, level slog.Level) *slog.Logger {
	return slog.New(slog.NewJSONHandler(w, &slog.HandlerOptions{
		Level: level,
		ReplaceAttr: func(_ []string, a slog.Attr) slog.Attr {
			k := strings.ToLower(a.Key)
			for _, s := range []string{"secret", "token", "password", "dsn", "pepper", "authorization", "signature"} {
				if strings.Contains(k, s) {
					return slog.String(a.Key, "[redacted]")
				}
			}
			return a
		},
	}))
}

// Parts are the components built from config, ready to serve or test.
type Parts struct {
	Config *config.Config
	Engine *engine.Engine
	API    http.Handler
	Admin  http.Handler
	// Enforcers run on their own interval in Serve.
	Enforcers  []enforcerLoop
	Dispatcher *notify.Dispatcher
	Dashboard  *dashboard.Dashboard
	closers    []func()
	logger     *slog.Logger
}

// Close releases connections.
func (p *Parts) Close() {
	for i := len(p.closers) - 1; i >= 0; i-- {
		p.closers[i]()
	}
}

// Deps lets tests swap the storage adapters.
type Deps struct {
	Store core.Store
	Cache interface {
		core.DecisionCache
		core.Counters
		core.ScoreStore
		core.ReplayCache
	}
	Clock core.Clock
	// Alert, if set, receives notifications instead of the dispatcher (tests).
	Alert func(core.Notification)
}

// Build creates all components. If deps is nil, Postgres and Redis are opened
// from the config.
func Build(ctx context.Context, cfg *config.Config, deps *Deps, logger *slog.Logger) (*Parts, error) {
	p := &Parts{Config: cfg, logger: logger}
	pepper, err := cfg.Pepper.Load()
	if err != nil {
		return nil, fmt.Errorf("pepper: %w", err)
	}
	kinds := map[core.SubjectKind]subject.KindSpec{}
	var kindList []core.SubjectKind
	for name, k := range cfg.SubjectKinds {
		kinds[core.SubjectKind(name)] = subject.KindSpec{IP: k.Type == "ip", CaseFold: k.CaseFold, MaxLen: k.MaxLen}
		kindList = append(kindList, core.SubjectKind(name))
	}
	hasher, err := subject.NewHasher(pepper, kinds)
	if err != nil {
		return nil, err
	}

	var clk core.Clock = clock.System{}
	var store core.Store
	var cache interface {
		core.DecisionCache
		core.Counters
		core.ScoreStore
		core.ReplayCache
	}
	if deps != nil {
		store, cache = deps.Store, deps.Cache
		if deps.Clock != nil {
			clk = deps.Clock
		}
	} else {
		dsn, err := cfg.Postgres.DSN.Load()
		if err != nil {
			return nil, fmt.Errorf("postgres dsn: %w", err)
		}
		pg, err := postgres.Open(ctx, string(dsn), cfg.Postgres.MaxConns)
		if err != nil {
			return nil, err
		}
		p.closers = append(p.closers, pg.Close)
		store = pg
		var pw []byte
		if cfg.Redis.Password != (config.SecretRef{}) {
			if pw, err = cfg.Redis.Password.Load(); err != nil {
				return nil, fmt.Errorf("redis password: %w", err)
			}
		}
		rc := rediscache.Open(rediscache.Options{
			Addr: cfg.Redis.Addr, Username: cfg.Redis.Username, Password: string(pw), DB: cfg.Redis.DB,
			TLS: cfg.Redis.TLS, Prefix: cfg.Redis.Prefix, Timeout: cfg.Redis.Timeout.D(),
		})
		p.closers = append(p.closers, func() { _ = rc.Close() })
		cache = rc
	}

	weights := normalize.EventKinds{}
	allowTTL := map[string]time.Duration{}
	for name, k := range cfg.EventKinds {
		weights[name] = k.Weight
		if k.AllowlistTTL > 0 {
			allowTTL[name] = k.AllowlistTTL.D()
		}
	}
	mappings := map[string]normalize.Mapping{}
	var keys []auth.SourceKey
	sources := map[string]httpapi.Source{}
	for _, s := range cfg.Sources {
		m := normalize.DefaultMapping(kindList)
		if len(s.Mapping) > 0 {
			m = normalize.Mapping{}
			if err := strictJSON(s.Mapping, &m); err != nil {
				return nil, fmt.Errorf("source %s mapping: %w", s.Name, err)
			}
		}
		mappings[s.Name] = m
		secret, err := s.Secret.Load()
		if err != nil {
			return nil, fmt.Errorf("source %s: %w", s.Name, err)
		}
		keys = append(keys, auth.SourceKey{ID: s.KeyID, Source: s.Name, Secret: secret})
		var attests []core.SubjectKind
		for _, a := range s.Attests {
			attests = append(attests, core.SubjectKind(a))
		}
		sources[s.Name] = httpapi.Source{Name: s.Name, Attests: attests, Limiter: ratelimit.New(s.RatePerSec, s.Burst, 1, nil)}
	}
	norm, err := normalize.New(hasher, weights, normalize.Limits{
		MaxEvents: cfg.Ingest.MaxEventsPerRequest, MaxSubjects: cfg.Ingest.MaxSubjectsPerEvent,
		MaxFields: cfg.Ingest.MaxFields, MaxFieldLen: cfg.Ingest.MaxFieldLen, MaxDepth: cfg.Ingest.MaxDepth,
	}, mappings, id.New)
	if err != nil {
		return nil, err
	}
	var detectors []core.Detector
	for _, d := range cfg.Detectors {
		det, err := detect.Build(d.Type, d.Name, d.Config)
		if err != nil {
			return nil, err
		}
		detectors = append(detectors, det)
	}
	pol := engine.Policy{
		HalfLife: cfg.Policy.HalfLife.D(), EscalationFactor: cfg.Policy.EscalationFactor,
		OffenceWindow: cfg.Policy.OffenceWindow.D(), MaxTTL: cfg.Policy.MaxTTL.D(),
	}
	for _, s := range cfg.Policy.Ladder {
		a, err := core.ParseAction(s.Action)
		if err != nil {
			return nil, err
		}
		pol.Ladder = append(pol.Ladder, engine.Step{Action: a, Score: s.Score, TTL: s.TTL.D()})
	}
	toKinds := func(ss []string) []core.SubjectKind {
		out := make([]core.SubjectKind, len(ss))
		for i, s := range ss {
			out[i] = core.SubjectKind(s)
		}
		return out
	}
	reg := metrics.New()
	var notifiers []core.Notifier
	if wh := cfg.Notifiers.Webhook; wh.Enabled {
		u, err := wh.URL.Load()
		if err != nil {
			return nil, fmt.Errorf("webhook url: %w", err)
		}
		w, err := notify.NewWebhook(string(u), wh.Format, wh.DashboardURL, wh.AllowHTTP)
		if err != nil {
			return nil, err
		}
		notifiers = append(notifiers, w)
	}
	p.Dispatcher = notify.NewDispatcher(notifiers, cfg.Notifiers.MaxPerMinute, 30*time.Minute, logger, reg, nil)
	eng, err := engine.New(engine.Options{
		Incidents: engine.IncidentOptions{
			Enabled: !cfg.Incidents.Disabled, QuietPeriod: cfg.Incidents.QuietPeriod.D(),
			GroupByKind: *cfg.Incidents.GroupByKind, MaxSubjects: cfg.Incidents.MaxSubjects,
		},
		Alert: alertFunc(deps, p.Dispatcher),
		Clock: clk, Normalizer: norm, Detectors: detectors, Store: store, Cache: cache, Counters: cache, Scores: cache,
		Hasher: hasher, Policy: pol, AllowlistTTL: allowTTL, AutoAllowKinds: toKinds(cfg.AutoAllowlistKinds),
		RawKinds: toKinds(cfg.RawSubjectKinds), Enforce: cfg.Enforcement.Enabled, Logger: logger, Metrics: reg,
	})
	if err != nil {
		return nil, err
	}
	verifier, err := auth.NewVerifier(keys, cfg.Ingest.TimestampWindow.D(), cache, clk)
	if err != nil {
		return nil, err
	}
	var tnames []string
	var tsecrets [][]byte
	var tscopes [][]string
	for _, t := range cfg.Tokens {
		s, err := t.Secret.Load()
		if err != nil {
			return nil, fmt.Errorf("token %s: %w", t.Name, err)
		}
		tnames, tsecrets, tscopes = append(tnames, t.Name), append(tsecrets, s), append(tscopes, t.Scopes)
	}
	tokens, err := auth.NewTokenSet(tnames, tsecrets, tscopes)
	if err != nil {
		return nil, err
	}
	p.Engine = eng
	trusted, err := cfg.TrustedPrefixes()
	if err != nil {
		return nil, err
	}
	p.API = httpapi.NewAPI(httpapi.APIOptions{
		Engine: eng, Verifier: verifier, Tokens: tokens, Hasher: hasher, Sources: sources,
		MaxBodyBytes: cfg.Ingest.MaxBodyBytes, CheckEnforce: cfg.Responders.Check.Enforce, Clock: clk, Logger: logger,
		AuthEnforce: cfg.Responders.AuthRequest.Enforce, AuthIPHeader: cfg.Responders.AuthRequest.ClientIPHeader,
		Resolver: realip.New(trusted),
	})
	if df := cfg.Enforcers.DenyFile; df.Enabled {
		e, err := denyfile.New(denyfile.Options{Path: df.Path, Enforce: df.Enforce, MaxEntries: df.MaxEntries})
		if err != nil {
			return nil, err
		}
		p.Enforcers = append(p.Enforcers, enforcerLoop{e: e, interval: df.Interval.D()})
	}
	if cf := cfg.Enforcers.Cloudflare; cf.Enabled {
		tok, err := cf.Token.Load()
		if err != nil {
			return nil, fmt.Errorf("cloudflare token: %w", err)
		}
		e, err := cloudflare.New(cloudflare.Options{
			AccountID: cf.AccountID, ListID: cf.ListID, Token: string(tok), APIBase: cf.APIBase,
			Enforce: cf.Enforce, MaxItems: cf.MaxItems, TakeOwnership: cf.TakeOwnership, VerifyEvery: cf.VerifyEvery.D(),
		})
		if err != nil {
			return nil, err
		}
		p.Enforcers = append(p.Enforcers, enforcerLoop{e: e, interval: cf.Interval.D()})
	}
	adminLimiter := ratelimit.New(cfg.Admin.RatePerSec, cfg.Admin.Burst, 1024, nil)
	var ui http.Handler
	if !cfg.Dashboard.Disabled {
		var kinds []string
		for k := range cfg.SubjectKinds {
			kinds = append(kinds, k)
		}
		sort.Strings(kinds)
		d, err := dashboard.New(dashboard.Options{
			Engine: eng, Tokens: tokens, Limiter: adminLimiter, Clock: clk, Logger: logger,
			SecureCookie: !cfg.Dashboard.InsecureCookie, SessionTTL: cfg.Dashboard.SessionTTL.D(),
			IdleTimeout: cfg.Dashboard.IdleTimeout.D(), SubjectKinds: kinds,
		})
		if err != nil {
			return nil, err
		}
		p.Dashboard = d
		ui = d.Handler()
	}
	p.Admin = httpapi.NewAdmin(httpapi.AdminOptions{
		Engine: eng, Tokens: tokens, Limiter: adminLimiter, Clock: clk, Logger: logger, UI: ui,
	})
	return p, nil
}

type enforcerLoop struct {
	e        core.Enforcer
	interval time.Duration
	failures int // consecutive failed syncs
}

// SyncEnforcers pushes the current active decisions to every enforcer once.
func (p *Parts) SyncEnforcers(ctx context.Context) {
	for i := range p.Enforcers {
		p.syncEnforcer(ctx, &p.Enforcers[i])
	}
}

// syncEnforcer runs one enforcer. After three failures in a row it alerts
// once; it alerts again when the enforcer recovers.
func (p *Parts) syncEnforcer(ctx context.Context, l *enforcerLoop) {
	ds, err := p.Engine.ActiveDecisions(ctx, 1_000_000)
	if err != nil {
		p.logger.Warn("enforcer sync skipped: store unavailable; keeping the last pushed state", "enforcer", l.e.Name(), "err", err)
		return
	}
	changed, n, err := l.e.Sync(ctx, ds, p.Engine.Now(), p.Engine.KillSwitch())
	name := l.e.Name()
	if err != nil {
		l.failures++
		p.Engine.Metrics().Inc("abgard_enforcer_errors_total", "enforcer", name)
		p.logger.Error("enforcer sync failed", "enforcer", name, "consecutive", l.failures, "err", err)
		if l.failures == 3 {
			p.Engine.Alert(core.Notification{Type: "enforcer.failing", Severity: "critical", Title: name + " enforcer failing",
				Text: name + " enforcer failed 3 syncs in a row; the edge keeps its last state. See abgard logs.", DedupeKey: "enforcer:" + name + ":down"})
		}
		return
	}
	if l.failures >= 3 {
		p.Engine.Alert(core.Notification{Type: "enforcer.recovered", Severity: "info", Title: name + " enforcer recovered",
			Text: name + " enforcer is syncing again.", DedupeKey: "enforcer:" + name + ":up"})
	}
	l.failures = 0
	if changed {
		p.logger.Info("enforcer updated", "enforcer", name, "entries", n)
	}
}

func strictJSON(b []byte, v any) error {
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}

// Migrate applies the embedded migrations.
func Migrate(ctx context.Context, cfg *config.Config) ([]string, error) {
	ref := cfg.Postgres.MigrateDSN
	if ref == (config.SecretRef{}) {
		ref = cfg.Postgres.DSN
	}
	dsn, err := ref.Load()
	if err != nil {
		return nil, err
	}
	pg, err := postgres.Open(ctx, string(dsn), 2)
	if err != nil {
		return nil, err
	}
	defer pg.Close()
	return postgres.Migrate(ctx, pg, migrations.FS)
}

// Serve runs both listeners and the background loops until ctx is done.
func (p *Parts) Serve(ctx context.Context) error {
	log := p.logger
	if err := p.Engine.RefreshSettings(ctx); err != nil {
		log.Warn("could not read kill switch at start", "err", err)
	}
	if err := p.Engine.Reconcile(ctx, 100000); err != nil {
		log.Warn("initial reconcile failed", "err", err)
	}
	if !p.Config.Enforcement.Enabled {
		log.Warn("enforcement disabled: decisions are recorded in dry-run mode")
	}
	go loop(ctx, 2*time.Second, func() {
		if err := p.Engine.RefreshSettings(ctx); err != nil {
			log.Warn("settings refresh failed; keeping last value", "err", err)
		}
	})
	go loop(ctx, time.Minute, func() {
		if err := p.Engine.Reconcile(ctx, 100000); err != nil {
			log.Warn("reconcile failed", "err", err)
		}
	})
	go loop(ctx, 10*time.Minute, func() {
		if err := p.Engine.Maintain(ctx, p.Config.Retention.Events.D(), p.Config.Retention.Decisions.D()); err != nil {
			log.Warn("maintenance failed", "err", err)
		}
	})
	go p.Dispatcher.Run(ctx)
	go loop(ctx, time.Minute, func() {
		if _, err := p.Engine.CloseQuietIncidents(ctx); err != nil {
			log.Warn("closing quiet incidents failed", "err", err)
		}
	})
	if *p.Config.Notifiers.DependencyDown {
		w := &DependencyWatcher{Engine: p.Engine}
		go loop(ctx, 10*time.Second, func() { w.Check(ctx) })
	}
	for i := range p.Enforcers {
		l := &p.Enforcers[i]
		p.syncEnforcer(ctx, l)
		go loop(ctx, l.interval, func() { p.syncEnforcer(ctx, l) })
	}
	servers := []*http.Server{
		newServer(p.Config.Listen.API, p.API, 5*time.Second),
		newServer(p.Config.Listen.Admin, p.Admin, 30*time.Second),
	}
	errc := make(chan error, len(servers))
	for _, s := range servers {
		log.Info("listening", "addr", s.Addr)
		go func(s *http.Server) {
			if err := s.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errc <- err
			}
		}(s)
	}
	var err error
	select {
	case <-ctx.Done():
	case err = <-errc:
	}
	shut, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for _, s := range servers {
		_ = s.Shutdown(shut)
	}
	return err
}

func newServer(addr string, h http.Handler, write time.Duration) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           h,
		ReadHeaderTimeout: 2 * time.Second,
		ReadTimeout:       5 * time.Second,
		WriteTimeout:      write,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
}

func loop(ctx context.Context, every time.Duration, fn func()) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			fn()
		}
	}
}

func alertFunc(deps *Deps, d *notify.Dispatcher) func(core.Notification) {
	if deps != nil && deps.Alert != nil {
		return deps.Alert
	}
	return d.Send
}
