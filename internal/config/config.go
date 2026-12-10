// Package config loads and validates abgard's JSON configuration. Secrets are
// never stored in the config file: they are referenced by environment
// variable or file path and loaded at start.
package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"regexp"
	"strings"
	"time"
)

// Duration is a time.Duration encoded as a Go duration string ("90s", "15m").
type Duration time.Duration

func (d *Duration) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return errors.New("duration must be a string such as \"15m\"")
	}
	v, err := time.ParseDuration(s)
	if err != nil {
		return err
	}
	*d = Duration(v)
	return nil
}

func (d Duration) MarshalJSON() ([]byte, error) { return json.Marshal(time.Duration(d).String()) }

// D returns the time.Duration.
func (d Duration) D() time.Duration { return time.Duration(d) }

// SecretRef points at a secret in an environment variable or a file.
type SecretRef struct {
	Env  string `json:"env,omitempty"`
	File string `json:"file,omitempty"`
	// value is an in-memory secret (replay's throwaway secrets); it can
	// never come from a config file.
	value string
}

// InMemorySecret returns a reference to a secret held in memory.
func InMemorySecret(v string) SecretRef { return SecretRef{value: v} }

// Load reads the secret. Errors name the reference, never the value.
func (s SecretRef) Load() ([]byte, error) {
	switch {
	case s.value != "":
		return []byte(s.value), nil
	case s.Env != "" && s.File != "":
		return nil, errors.New("secret reference must set env or file, not both")
	case s.Env != "":
		v, ok := os.LookupEnv(s.Env)
		if !ok || v == "" {
			return nil, fmt.Errorf("secret environment variable %s is not set", s.Env)
		}
		return []byte(v), nil
	case s.File != "":
		b, err := os.ReadFile(s.File)
		if err != nil {
			return nil, fmt.Errorf("reading secret file %s: %w", s.File, err)
		}
		b = bytes.TrimRight(b, "\r\n")
		if len(b) == 0 {
			return nil, fmt.Errorf("secret file %s is empty", s.File)
		}
		return b, nil
	default:
		return nil, errors.New("secret reference is empty")
	}
}

// Config is the whole configuration.
type Config struct {
	Listen             Listen                 `json:"listen"`
	TrustedProxies     []string               `json:"trusted_proxies"`
	Postgres           Postgres               `json:"postgres"`
	Redis              Redis                  `json:"redis"`
	Pepper             SecretRef              `json:"pepper"`
	Ingest             Ingest                 `json:"ingest"`
	SubjectKinds       map[string]SubjectKind `json:"subject_kinds"`
	EventKinds         map[string]EventKind   `json:"event_kinds"`
	Sources            []Source               `json:"sources"`
	Tokens             []Token                `json:"tokens"`
	Detectors          []Detector             `json:"detectors"`
	Policy             Policy                 `json:"policy"`
	Enforcement        Enforcement            `json:"enforcement"`
	Responders         Responders             `json:"responders"`
	Retention          Retention              `json:"retention"`
	RawSubjectKinds    []string               `json:"raw_subject_kinds"`
	AutoAllowlistKinds []string               `json:"auto_allowlist_kinds"`
	Admin              Admin                  `json:"admin"`
	Enforcers          Enforcers              `json:"enforcers"`
	Incidents          Incidents              `json:"incidents"`
	Notifiers          Notifiers              `json:"notifiers"`
	Dashboard          Dashboard              `json:"dashboard"`
}

// Incidents configure grouping of related decisions.
type Incidents struct {
	Disabled    bool     `json:"disabled"`
	QuietPeriod Duration `json:"quiet_period"`
	GroupByKind *bool    `json:"group_by_kind"` // default true
	MaxSubjects int      `json:"max_subjects"`
}

// Notifiers configure operator alerts.
type Notifiers struct {
	Webhook        Webhook `json:"webhook"`
	MaxPerMinute   int     `json:"max_per_minute"`
	DependencyDown *bool   `json:"dependency_alerts"` // default true
}

// Webhook posts alerts to a Slack-compatible or generic JSON endpoint.
type Webhook struct {
	Enabled      bool      `json:"enabled"`
	URL          SecretRef `json:"url"` // the URL usually embeds a token, so it is a secret
	Format       string    `json:"format"`
	AllowHTTP    bool      `json:"allow_http"`
	DashboardURL string    `json:"dashboard_url"`
}

// Dashboard configures the server-rendered UI on the admin listener.
type Dashboard struct {
	Disabled       bool     `json:"disabled"`
	InsecureCookie bool     `json:"insecure_cookie"` // only for plain-HTTP loopback access
	SessionTTL     Duration `json:"session_ttl"`
	IdleTimeout    Duration `json:"idle_timeout"`
}

// Enforcers configure push-style enforcement.
type Enforcers struct {
	DenyFile   DenyFile   `json:"deny_file"`
	Cloudflare Cloudflare `json:"cloudflare"`
}

// Cloudflare keeps a dedicated Cloudflare custom IP list equal to the active
// enforced IP blocks. Token scope: Account > Account Filter Lists > Edit,
// for this account only.
type Cloudflare struct {
	Enabled       bool      `json:"enabled"`
	Enforce       bool      `json:"enforce"` // false: compute and log the diff only
	AccountID     string    `json:"account_id"`
	ListID        string    `json:"list_id"`
	Token         SecretRef `json:"token"`
	APIBase       string    `json:"api_base"` // default https://api.cloudflare.com/client/v4
	Interval      Duration  `json:"interval"`
	VerifyEvery   Duration  `json:"verify_every"`
	MaxItems      int       `json:"max_items"`
	TakeOwnership bool      `json:"take_ownership"`
}

// DenyFile writes active IP blocks to an nginx geo include file.
type DenyFile struct {
	Enabled    bool     `json:"enabled"`
	Enforce    bool     `json:"enforce"` // false: writes <path>.dryrun
	Path       string   `json:"path"`
	Interval   Duration `json:"interval"`
	MaxEntries int      `json:"max_entries"`
}

type Listen struct {
	API              string `json:"api"`
	Admin            string `json:"admin"`
	AllowPublicAdmin bool   `json:"allow_public_admin"`
}

type Postgres struct {
	DSN        SecretRef `json:"dsn"`
	MigrateDSN SecretRef `json:"migrate_dsn"` // optional owner role for migrations; dsn is used if empty
	MaxConns   int32     `json:"max_conns"`
}

type Redis struct {
	Addr     string    `json:"addr"`
	Username string    `json:"username"`
	Password SecretRef `json:"password"`
	DB       int       `json:"db"`
	Prefix   string    `json:"prefix"`
	Timeout  Duration  `json:"timeout"`
	TLS      bool      `json:"tls"`
}

type Ingest struct {
	MaxBodyBytes        int64    `json:"max_body_bytes"`
	TimestampWindow     Duration `json:"timestamp_window"`
	MaxEventsPerRequest int      `json:"max_events_per_request"`
	MaxSubjectsPerEvent int      `json:"max_subjects_per_event"`
	MaxFields           int      `json:"max_fields"`
	MaxFieldLen         int      `json:"max_field_len"`
	MaxDepth            int      `json:"max_depth"`
}

type SubjectKind struct {
	Type     string `json:"type"` // "ip" or "" (string)
	CaseFold bool   `json:"case_fold"`
	MaxLen   int    `json:"max_len"`
}

type EventKind struct {
	Weight       float64  `json:"weight"`
	AllowlistTTL Duration `json:"allowlist_ttl"` // >0: proven subjects of auto_allowlist_kinds get allowlisted
}

// Source is one reporting party.
type Source struct {
	Name       string          `json:"name"`
	KeyID      string          `json:"key_id"`
	Secret     SecretRef       `json:"secret"`
	Attests    []string        `json:"attests"`
	RatePerSec float64         `json:"rate_per_sec"`
	Burst      int             `json:"burst"`
	Mapping    json.RawMessage `json:"mapping,omitempty"`
}

type Token struct {
	Name   string    `json:"name"`
	Secret SecretRef `json:"secret"`
	Scopes []string  `json:"scopes"`
}

type Detector struct {
	Name   string          `json:"name"`
	Type   string          `json:"type"`
	Config json.RawMessage `json:"config"`
}

type Step struct {
	Action string   `json:"action"`
	Score  float64  `json:"score"`
	TTL    Duration `json:"ttl"`
}

type Policy struct {
	HalfLife         Duration `json:"half_life"`
	Ladder           []Step   `json:"ladder"`
	EscalationFactor float64  `json:"escalation_factor"`
	OffenceWindow    Duration `json:"offence_window"`
	MaxTTL           Duration `json:"max_ttl"`
}

// Enforcement is off unless enabled explicitly: decisions are recorded in
// dry-run mode.
type Enforcement struct {
	Enabled bool `json:"enabled"`
}

type Responders struct {
	Check       ResponderConfig `json:"check"`
	AuthRequest AuthRequest     `json:"auth_request"`
}

// AuthRequest configures the nginx auth_request responder (GET /v1/auth).
type AuthRequest struct {
	Enforce        bool   `json:"enforce"`
	ClientIPHeader string `json:"client_ip_header"` // set by nginx from $remote_addr
}

type ResponderConfig struct {
	Enforce bool `json:"enforce"`
}

type Retention struct {
	Events    Duration `json:"events"`
	Decisions Duration `json:"decisions"`
}

type Admin struct {
	RatePerSec float64 `json:"rate_per_sec"`
	Burst      int     `json:"burst"`
}

// Hard ceilings that config cannot exceed.
const (
	CeilingTTL       = 30 * 24 * time.Hour
	CeilingBodyBytes = 1 << 20
)

var nameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

// ValidName reports whether s is a valid kind, source or rule name.
func ValidName(s string) bool { return nameRe.MatchString(s) }

// Load reads, decodes and validates the config at path.
func Load(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(b)
}

// Parse decodes and validates config bytes. Unknown fields are errors, so a
// typo in a security setting cannot be silently ignored.
func Parse(b []byte) (*Config, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var c Config
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	if dec.More() {
		return nil, errors.New("config: trailing data")
	}
	c.applyDefaults()
	if err := c.Validate(); err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	return &c, nil
}

func (c *Config) applyDefaults() {
	if c.Listen.API == "" {
		c.Listen.API = "127.0.0.1:8081"
	}
	if c.Listen.Admin == "" {
		c.Listen.Admin = "127.0.0.1:8082"
	}
	in := &c.Ingest
	if in.MaxBodyBytes == 0 {
		in.MaxBodyBytes = 64 << 10
	}
	if in.TimestampWindow == 0 {
		in.TimestampWindow = Duration(60 * time.Second)
	}
	if in.MaxEventsPerRequest == 0 {
		in.MaxEventsPerRequest = 50
	}
	if in.MaxSubjectsPerEvent == 0 {
		in.MaxSubjectsPerEvent = 8
	}
	if in.MaxFields == 0 {
		in.MaxFields = 16
	}
	if in.MaxFieldLen == 0 {
		in.MaxFieldLen = 256
	}
	if in.MaxDepth == 0 {
		in.MaxDepth = 8
	}
	if c.Redis.Prefix == "" {
		c.Redis.Prefix = "ag:"
	}
	if c.Redis.Timeout == 0 {
		c.Redis.Timeout = Duration(25 * time.Millisecond)
	}
	if c.Postgres.MaxConns == 0 {
		c.Postgres.MaxConns = 10
	}
	if c.Policy.EscalationFactor == 0 {
		c.Policy.EscalationFactor = 2
	}
	if c.Policy.OffenceWindow == 0 {
		c.Policy.OffenceWindow = Duration(24 * time.Hour)
	}
	if c.Policy.MaxTTL == 0 {
		c.Policy.MaxTTL = Duration(7 * 24 * time.Hour)
	}
	if c.Retention.Events == 0 {
		c.Retention.Events = Duration(30 * 24 * time.Hour)
	}
	if c.Retention.Decisions == 0 {
		c.Retention.Decisions = Duration(180 * 24 * time.Hour)
	}
	// Defaults only name kinds the config declares: a deployment without
	// accounts (or IPs) must not fail validation over a default it never chose.
	if c.RawSubjectKinds == nil {
		c.RawSubjectKinds = c.declared("ip")
	}
	if c.AutoAllowlistKinds == nil {
		c.AutoAllowlistKinds = c.declared("account")
	}
	if c.Responders.AuthRequest.ClientIPHeader == "" {
		c.Responders.AuthRequest.ClientIPHeader = "X-Abgard-Client-IP"
	}
	if c.Enforcers.DenyFile.Interval == 0 {
		c.Enforcers.DenyFile.Interval = Duration(10 * time.Second)
	}
	if c.Enforcers.Cloudflare.Interval == 0 {
		c.Enforcers.Cloudflare.Interval = Duration(60 * time.Second)
	}
	if c.Enforcers.Cloudflare.VerifyEvery == 0 {
		c.Enforcers.Cloudflare.VerifyEvery = Duration(5 * time.Minute)
	}
	if c.Enforcers.Cloudflare.MaxItems == 0 {
		c.Enforcers.Cloudflare.MaxItems = 9000
	}
	if c.Enforcers.DenyFile.MaxEntries == 0 {
		c.Enforcers.DenyFile.MaxEntries = 50000
	}
	if c.Incidents.QuietPeriod == 0 {
		c.Incidents.QuietPeriod = Duration(30 * time.Minute)
	}
	if c.Incidents.GroupByKind == nil {
		t := true
		c.Incidents.GroupByKind = &t
	}
	if c.Incidents.MaxSubjects == 0 {
		c.Incidents.MaxSubjects = 1000
	}
	if c.Notifiers.MaxPerMinute == 0 {
		c.Notifiers.MaxPerMinute = 10
	}
	if c.Notifiers.DependencyDown == nil {
		t := true
		c.Notifiers.DependencyDown = &t
	}
	if c.Dashboard.SessionTTL == 0 {
		c.Dashboard.SessionTTL = Duration(8 * time.Hour)
	}
	if c.Dashboard.IdleTimeout == 0 {
		c.Dashboard.IdleTimeout = Duration(30 * time.Minute)
	}
	if c.Admin.RatePerSec == 0 {
		c.Admin.RatePerSec = 5
	}
	if c.Admin.Burst == 0 {
		c.Admin.Burst = 20
	}
}

// declared returns the given kinds that are configured as subject kinds.
func (c *Config) declared(kinds ...string) []string {
	out := []string{}
	for _, k := range kinds {
		if _, ok := c.SubjectKinds[k]; ok {
			out = append(out, k)
		}
	}
	return out
}

// Validate checks the whole config and returns all problems found.
func (c *Config) Validate() error {
	var errs []error
	add := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }

	if err := checkListen(c.Listen.Admin, c.Listen.AllowPublicAdmin); err != nil {
		add("listen.admin: %v", err)
	}
	if _, _, err := net.SplitHostPort(c.Listen.API); err != nil {
		add("listen.api: %v", err)
	}
	if c.Listen.API == c.Listen.Admin {
		add("listen.api and listen.admin must differ")
	}
	if _, err := c.TrustedPrefixes(); err != nil {
		add("trusted_proxies: %v", err)
	}
	in := c.Ingest
	if in.MaxBodyBytes < 1024 || in.MaxBodyBytes > CeilingBodyBytes {
		add("ingest.max_body_bytes must be between 1024 and %d", CeilingBodyBytes)
	}
	if in.TimestampWindow.D() < 5*time.Second || in.TimestampWindow.D() > 10*time.Minute {
		add("ingest.timestamp_window must be between 5s and 10m")
	}
	if in.MaxEventsPerRequest < 1 || in.MaxEventsPerRequest > 1000 {
		add("ingest.max_events_per_request must be between 1 and 1000")
	}
	if in.MaxSubjectsPerEvent < 1 || in.MaxSubjectsPerEvent > 32 {
		add("ingest.max_subjects_per_event must be between 1 and 32")
	}
	if in.MaxFields < 0 || in.MaxFields > 64 || in.MaxFieldLen < 1 || in.MaxFieldLen > 4096 {
		add("ingest.max_fields must be 0..64 and max_field_len 1..4096")
	}
	if in.MaxDepth < 3 || in.MaxDepth > 32 {
		add("ingest.max_depth must be between 3 and 32")
	}
	if len(c.SubjectKinds) == 0 {
		add("subject_kinds must not be empty")
	}
	for name, k := range c.SubjectKinds {
		if !ValidName(name) {
			add("subject_kinds: invalid name %q", name)
		}
		if k.Type != "" && k.Type != "ip" {
			add("subject_kinds.%s.type must be \"ip\" or empty", name)
		}
		if k.MaxLen < 0 || k.MaxLen > 1024 {
			add("subject_kinds.%s.max_len must be 0..1024", name)
		}
	}
	if len(c.EventKinds) == 0 {
		add("event_kinds must not be empty")
	}
	for name, k := range c.EventKinds {
		if !ValidName(name) {
			add("event_kinds: invalid name %q", name)
		}
		if k.Weight < 0 || k.Weight > 1000 {
			add("event_kinds.%s.weight must be 0..1000", name)
		}
		if k.AllowlistTTL < 0 || k.AllowlistTTL.D() > 365*24*time.Hour {
			add("event_kinds.%s.allowlist_ttl must be 0..8760h", name)
		}
	}
	names, keys := map[string]bool{}, map[string]bool{}
	for i, s := range c.Sources {
		if !ValidName(s.Name) || names[s.Name] {
			add("sources[%d]: invalid or duplicate name", i)
		}
		if s.KeyID == "" || keys[s.KeyID] || len(s.KeyID) > 64 {
			add("sources[%d]: invalid or duplicate key_id", i)
		}
		names[s.Name], keys[s.KeyID] = true, true
		for _, k := range s.Attests {
			if _, ok := c.SubjectKinds[k]; !ok {
				add("sources[%d].attests: unknown subject kind %q", i, k)
			}
		}
		if s.RatePerSec <= 0 || s.RatePerSec > 10000 || s.Burst < 1 || s.Burst > 100000 {
			add("sources[%d]: rate_per_sec must be 0<r<=10000 and burst 1..100000", i)
		}
	}
	if len(c.Sources) == 0 {
		add("sources must not be empty")
	}
	tnames := map[string]bool{}
	for i, t := range c.Tokens {
		if !ValidName(t.Name) || tnames[t.Name] {
			add("tokens[%d]: invalid or duplicate name", i)
		}
		tnames[t.Name] = true
		if len(t.Scopes) == 0 {
			add("tokens[%d]: scopes must not be empty", i)
		}
	}
	dnames := map[string]bool{}
	for i, d := range c.Detectors {
		if !ValidName(d.Name) || dnames[d.Name] {
			add("detectors[%d]: invalid or duplicate name", i)
		}
		dnames[d.Name] = true
		if d.Type == "" {
			add("detectors[%d]: type is required", i)
		}
	}
	errs = append(errs, c.validatePolicy()...)
	for _, k := range append(append([]string{}, c.RawSubjectKinds...), c.AutoAllowlistKinds...) {
		if _, ok := c.SubjectKinds[k]; !ok {
			add("raw_subject_kinds/auto_allowlist_kinds: unknown subject kind %q", k)
		}
	}
	if c.Retention.Events.D() < time.Hour || c.Retention.Decisions.D() < c.Policy.MaxTTL.D() {
		add("retention.events must be >= 1h and retention.decisions >= policy.max_ttl")
	}
	if c.Redis.Addr == "" {
		add("redis.addr is required")
	}
	if !strings.HasSuffix(c.Redis.Prefix, ":") || len(c.Redis.Prefix) > 16 {
		add("redis.prefix must end with ':' and be at most 16 bytes")
	}
	if c.Redis.Timeout.D() <= 0 || c.Redis.Timeout.D() > time.Second {
		add("redis.timeout must be in (0, 1s]")
	}
	if df := c.Enforcers.DenyFile; df.Enabled {
		if !isAbs(df.Path) {
			add("enforcers.deny_file.path must be an absolute path")
		}
		if df.Interval.D() < time.Second || df.Interval.D() > time.Hour {
			add("enforcers.deny_file.interval must be 1s..1h")
		}
		if df.MaxEntries < 1 || df.MaxEntries > 1000000 {
			add("enforcers.deny_file.max_entries must be 1..1000000")
		}
	}
	if q := c.Incidents.QuietPeriod.D(); q < time.Minute || q > 24*time.Hour {
		add("incidents.quiet_period must be 1m..24h")
	}
	if c.Incidents.MaxSubjects < 1 || c.Incidents.MaxSubjects > 100000 {
		add("incidents.max_subjects must be 1..100000")
	}
	if c.Notifiers.MaxPerMinute < 1 || c.Notifiers.MaxPerMinute > 600 {
		add("notifiers.max_per_minute must be 1..600")
	}
	if c.Notifiers.Webhook.Enabled && c.Notifiers.Webhook.URL == (SecretRef{}) {
		add("notifiers.webhook.url is required when the webhook is enabled")
	}
	if d := c.Dashboard; d.SessionTTL.D() < time.Minute || d.SessionTTL.D() > 24*time.Hour || d.IdleTimeout.D() < time.Minute || d.IdleTimeout > d.SessionTTL {
		add("dashboard.session_ttl must be 1m..24h and idle_timeout 1m..session_ttl")
	}
	if cf := c.Enforcers.Cloudflare; cf.Enabled {
		if cf.Interval.D() < 30*time.Second || cf.Interval.D() > time.Hour {
			add("enforcers.cloudflare.interval must be 30s..1h (Cloudflare limits list writes)")
		}
		if cf.VerifyEvery.D() < cf.Interval.D() || cf.VerifyEvery.D() > 24*time.Hour {
			add("enforcers.cloudflare.verify_every must be interval..24h")
		}
		if cf.MaxItems < 1 || cf.MaxItems > 500000 {
			add("enforcers.cloudflare.max_items must be 1..500000")
		}
		if cf.Token == (SecretRef{}) || cf.AccountID == "" || cf.ListID == "" {
			add("enforcers.cloudflare needs account_id, list_id and token")
		}
		if cf.APIBase != "" && !strings.HasPrefix(cf.APIBase, "https://") {
			add("enforcers.cloudflare.api_base must be https")
		}
	}
	if len(c.TrustedProxies) == 0 && c.Responders.AuthRequest.Enforce {
		add("responders.auth_request needs trusted_proxies: the nginx address must be trusted")
	}
	if c.Admin.RatePerSec <= 0 || c.Admin.Burst < 1 {
		add("admin.rate_per_sec and admin.burst must be positive")
	}
	return errors.Join(errs...)
}

func (c *Config) validatePolicy() []error {
	var errs []error
	p := c.Policy
	if p.HalfLife.D() < time.Second || p.HalfLife.D() > 30*24*time.Hour {
		errs = append(errs, errors.New("policy.half_life must be between 1s and 720h"))
	}
	if p.MaxTTL.D() <= 0 || p.MaxTTL.D() > CeilingTTL {
		errs = append(errs, fmt.Errorf("policy.max_ttl must be in (0, %s]", CeilingTTL))
	}
	if p.EscalationFactor < 1 || p.EscalationFactor > 10 {
		errs = append(errs, errors.New("policy.escalation_factor must be 1..10"))
	}
	if p.OffenceWindow.D() <= 0 {
		errs = append(errs, errors.New("policy.offence_window must be positive"))
	}
	if len(p.Ladder) == 0 {
		errs = append(errs, errors.New("policy.ladder must not be empty"))
	}
	prevScore, prevAction := 0.0, -1
	for i, s := range p.Ladder {
		a := actionIndex(s.Action)
		switch {
		case a <= 0:
			errs = append(errs, fmt.Errorf("policy.ladder[%d].action must be watch, throttle, challenge or block", i))
		case i == 0 && s.Action == "block":
			errs = append(errs, errors.New("policy.ladder must not start with block"))
		}
		if s.Score <= prevScore {
			errs = append(errs, fmt.Errorf("policy.ladder[%d].score must be positive and increase", i))
		}
		if a <= prevAction {
			errs = append(errs, fmt.Errorf("policy.ladder[%d].action must be stronger than the previous step", i))
		}
		if s.TTL.D() <= 0 || s.TTL.D() > p.MaxTTL.D() {
			errs = append(errs, fmt.Errorf("policy.ladder[%d].ttl must be in (0, max_ttl]", i))
		}
		prevScore, prevAction = s.Score, a
	}
	return errs
}

func actionIndex(s string) int {
	switch s {
	case "watch":
		return 1
	case "throttle":
		return 2
	case "challenge":
		return 3
	case "block":
		return 4
	}
	return -1
}

func isAbs(p string) bool {
	return strings.HasPrefix(p, "/") || len(p) > 2 && p[1] == ':' && (p[2] == '\\' || p[2] == '/')
}

// TrustedPrefixes parses trusted_proxies.
func (c *Config) TrustedPrefixes() ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, s := range c.TrustedProxies {
		if p, err := netip.ParsePrefix(s); err == nil {
			out = append(out, p.Masked())
			continue
		}
		a, err := netip.ParseAddr(s)
		if err != nil {
			return nil, fmt.Errorf("invalid address or prefix %q", s)
		}
		out = append(out, netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen()))
	}
	return out, nil
}

// checkListen requires the admin listener to be loopback unless explicitly
// allowed otherwise.
func checkListen(addr string, allowPublic bool) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	if allowPublic {
		return nil
	}
	if host == "localhost" {
		return nil
	}
	a, err := netip.ParseAddr(host)
	if err != nil || !a.IsLoopback() {
		return errors.New("admin listener must bind to a loopback address unless allow_public_admin is true")
	}
	return nil
}
