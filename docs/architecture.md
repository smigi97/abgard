# abgard: architecture (Phase 0)

Status: draft for review, 2026-12-10. Code below is a design sketch, not compiled.
Security controls refer to `threat-model.md` by ID (S1, T5, [T-4] …).

### Decisions so far (2026-12-10)

| Topic | Decision |
|---|---|
| Name | **abgard** (was the working name abuseguard). No GitHub repository and no Go module with that name found on 2026-12-10 |
| Module path | `github.com/smigi97/abgard` (lowercase, as the GitHub login is shown; Go module paths are case-sensitive) |
| Go | `go 1.26` minimum in `go.mod`; built and tested with go1.27.5 |
| Config format | JSON, standard library only |
| Dependencies approved | `github.com/jackc/pgx/v5`, `github.com/redis/go-redis/v9` (re-checked with `go list -m` before adding) |
| Tools installed | Go 1.27.5 (checksum verified against go.dev), `govulncheck` v1.10.0, `staticcheck` 2026.2.2, all under `E:\Tools` |
| Licence | Open: Apache-2.0 recommended, decided before P5 |

P1 is built (see `docs/reports/p1.md`). Where the code differs from this document, the
report's "Deviations" section and the ADRs in `docs/adr/` are current.

---

## 1. Shape

One Go binary, three roles selected by subcommand:

- `abgard serve`: API listener (ingest, check, auth_request), admin listener
  (admin API, dashboard, metrics), background loops (reconcile, retention, incidents).
- `abgard <cli command>`: talks to Postgres directly for read commands and through
  the admin API for write commands, so every change goes through the same audit path.
- `abgard migrate`: applies embedded SQL migrations.

```
                 ┌───────────────────────────── abgard serve ─────────────────────────────┐
 app SDK ──HMAC──►  Source(http) ─► Normalizer ─► Detectors ─► ScoringPolicy ─► DecisionService │
                 │                       │                                        │   │        │
                 │                       ▼                                        │   ▼        │
                 │                  EventStore (PG)                 DecisionStore(PG) DecisionCache(Redis)
                 │                                                                │   │        │
 nginx ─auth_req─►  Responder(auth_request) ◄──────────── DecisionCache ◄──────────┘   │        │
 app  ──check────►  Responder(check JSON)   ◄──────────── DecisionCache                │        │
                 │                                                     Enforcers(deny file) ◄──┘
                 │  IncidentGrouper (P3) ─► IncidentStore (PG) ─► Notifiers (webhook)          │
                 └────────────────────────────────────────────────────────────────────────────┘
 operator ──► admin listener (127.0.0.1): admin API, dashboard, /metrics, audit log
```

Core packages (`internal/core/...`) import only the standard library. Adapters live in
`internal/adapters/<kind>/<name>` and register themselves in a registry by name. Config
enables them by name. Nothing app-specific (blockchain, Laravel, vendor) is in core.

### Proposed layout

```
cmd/abgard/          main, subcommand dispatch (stdlib flag)
internal/core/           Event, Subject, Signal, Decision types, interfaces, pipeline, policy
internal/realip/         trusted-proxy client IP resolution, IPv6 /64 aggregation
internal/auth/           HMAC verification, replay cache interface, bearer token scopes
internal/config/         config load + validation (fail fast)
internal/adapters/source/httpingest
internal/adapters/normalizer/jsonmap
internal/adapters/detector/{velocity,threshold,pattern}
internal/adapters/store/postgres      (EventStore, DecisionStore, IncidentStore, AuditLog)
internal/adapters/cache/redis         (DecisionCache, ReplayCache, Counters)
internal/adapters/responder/{checkjson,authrequest}
internal/adapters/enforcer/denyfile
internal/adapters/notifier/webhook    (P3)
internal/admin/          admin API, dashboard (html/template), metrics text exposition
migrations/              *.sql, embedded with //go:embed
sdk/laravel/             PHP package (P2)
deploy/                  Dockerfile, docker-compose example, nginx snippets
```

---

## 2. Core types

```go
package core

// SubjectKind is a config-declared identifier type: "ip", "account", "device",
// "wallet", "email", ... Core treats them as opaque strings.
type SubjectKind string

// Provenance says whether the value was proven by the reporting party.
type Provenance uint8

const (
	Claimed Provenance = iota // came from an attacker-controllable field: scrutiny only
	Proven                    // trusted IP, authenticated account, server-issued device token
)

type Subject struct {
	Kind       SubjectKind
	Hash       [32]byte      // HMAC-SHA256(pepper, kind || 0x00 || normalized value)
	Raw        string        // kept in memory only; persisted only for active decisions that need it
	Provenance Provenance
}

type Event struct {
	ID          EventID       // UUIDv7, generated on ingest
	Source      string        // from the authenticated key id, never from the body (S3)
	Kind        string        // must be declared in config
	Weight      float64       // from config per kind; a source may scale within [0, max]
	Subjects    []Subject     // bounded: max_subjects_per_event
	Evidence    Evidence      // redacted, size-bounded key/value pairs + opaque evidence_ref
	OccurredAt  time.Time     // claimed by the source: evidence only
	ReceivedAt  time.Time     // from Clock: used for scoring (T8)
}

type Signal struct {
	Rule     string    // rule id from config, e.g. "velocity.claims_per_ip"
	Subject  Subject   // always a Proven subject, or a Claimed one for "watch" only
	Weight   float64
	EventIDs []EventID // evidence for explain
	Note     string    // short, rule-generated, no raw PII
}

type Action uint8

const (
	ActionAllow Action = iota
	ActionWatch
	ActionThrottle
	ActionChallenge
	ActionBlock
)

type Mode uint8

const (
	ModeDryRun Mode = iota // recorded and explained, not enforced
	ModeEnforce
)

type Decision struct {
	ID         DecisionID
	Subject    Subject
	Action     Action
	Mode       Mode
	Score      float64
	Offence    int          // 1 for first, escalates TTL on repeat
	Reason     string       // rule ids + short note
	Evidence   []EventID
	CreatedBy  string       // "rule:<id>" or "admin:<token-name>"
	CreatedAt  time.Time
	ExpiresAt  time.Time    // every decision expires (no permanent auto-blocks)
	RevokedAt  *time.Time
	RevokedBy  string
}

// Invariant enforced in policy, in DecisionService and in Postgres (T5):
//   Subject.Provenance == Claimed  =>  Action <= ActionWatch
```

## 3. Interfaces

```go
package core

type Clock interface{ Now() time.Time }

// Source receives or pulls raw facts. httpingest is push-based: it calls sink.
type Source interface {
	Name() string
	Start(ctx context.Context, sink RawSink) error
}

type RawFact struct {
	SourceName string            // set by the authenticated transport
	Attests    []SubjectKind     // from source config: kinds this source may prove
	Body       []byte            // already size-limited
	ReceivedAt time.Time
}

type RawSink interface{ Accept(ctx context.Context, f RawFact) error }

// Normalizer maps a raw fact to zero or more Events. The jsonmap implementation
// uses config-declared field paths; unknown kinds are rejected.
type Normalizer interface {
	Normalize(ctx context.Context, f RawFact) ([]Event, error)
}

// Detector turns events into signals. Stateful detectors use Counters.
type Detector interface {
	Name() string
	Detect(ctx context.Context, ev Event, c Counters) ([]Signal, error)
}

// Counters are bounded, TTL'd windowed counters (Redis in production).
type Counters interface {
	Incr(ctx context.Context, key CounterKey, window time.Duration) (int64, error)
}

// ScoringPolicy owns decay, the ladder and escalation. Pure logic + ScoreStore.
type ScoringPolicy interface {
	Evaluate(ctx context.Context, sigs []Signal, now time.Time) ([]Decision, error)
}

type ScoreStore interface {
	// AddDecayed applies exponential decay to the stored score and adds w, atomically.
	AddDecayed(ctx context.Context, s Subject, w float64, halfLife time.Duration, now time.Time) (float64, error)
}

// Durable stores (Postgres).
type EventStore interface {
	Append(ctx context.Context, evs []Event) error
	BySubject(ctx context.Context, kind SubjectKind, hash [32]byte, since time.Time, limit int) ([]Event, error)
}

type DecisionStore interface {
	Create(ctx context.Context, d Decision) (Decision, error)
	Revoke(ctx context.Context, id DecisionID, by, reason string) (Decision, error)
	Active(ctx context.Context, now time.Time, page Page) ([]Decision, error)
	PriorOffences(ctx context.Context, s Subject, since time.Time) (int, error)
	ExpireRaw(ctx context.Context, now time.Time) (int, error) // nulls raw values (I4)
}

type AllowlistStore interface {
	Add(ctx context.Context, e AllowEntry) error
	Remove(ctx context.Context, kind SubjectKind, hash [32]byte, by string) error
	IsAllowed(ctx context.Context, kind SubjectKind, hash [32]byte, now time.Time) (bool, error)
}

type IncidentStore interface { /* P3: Open, Attach, Close, List, Get */ }

type AuditLog interface {
	Record(ctx context.Context, a AuditEntry) error // append-only
}

// DecisionCache answers the hot question. Redis in production.
type DecisionCache interface {
	Put(ctx context.Context, d Decision) error           // TTL = ExpiresAt - now
	Delete(ctx context.Context, s Subject) error
	PutAllow(ctx context.Context, kind SubjectKind, hash [32]byte, ttl time.Duration) error
	// Lookup checks allowlist and decisions for all subjects in one round trip.
	Lookup(ctx context.Context, subjects []Subject) (CacheResult, error)
}

// Responder answers a live question in the caller's shape. Responders only read.
type Responder interface {
	Name() string
	Handler() http.Handler
}

// Enforcer pushes active decisions somewhere else. Must be idempotent:
// Sync receives the full desired state, not deltas (reconciliation by design).
type Enforcer interface {
	Name() string
	Sync(ctx context.Context, active []Decision) error
}

type Notifier interface {
	Name() string
	Notify(ctx context.Context, n Notification) error
}
```

Registry: `registry.Register[T](kind, name string, factory func(cfg json.RawMessage, deps Deps) (T, error))`.
Config: `{"enforcers": [{"type": "denyfile", "enabled": true, "enforce": false, ...}]}`.

---

## 4. Event processing (write path)

```
POST /v1/events
 1. MaxBytesReader (64 KiB default)                                   T2
 2. Verify HMAC, timestamp window, nonce SET NX in Redis              S1, S2
    Redis down → 503 (see §9)
 3. Per-source token bucket                                           D1
 4. Normalizer → []Event; provenance from source.attests              T1
 5. Allowlist + subject hashing (pepper)                              I4
 6. EventStore.Append (Postgres). PG down → 503, nothing scored       D6
 7. Detectors → Signals (Counters in Redis, all keys TTL'd)           D2
 8. Claimed-subject weight is re-attributed to proven co-subjects     §6.1 TM
 9. ScoringPolicy.Evaluate → candidate decisions
10. DecisionService: invariant check, allowlist check, kill switch,
    mode = dry-run unless enforcement enabled; PG commit first,
    then Redis Put; audit record
11. Respond 202 {accepted: n}. Decisions are never returned to sources.
```

Steps 4–10 run synchronously for P1 (simple, testable, bounded by rate limits). If
latency becomes a problem, an in-process bounded queue can be added later; I am not
building it now.

### Scoring policy

- Score per proven subject with exponential decay: `s(t) = s(t0)·2^(−Δt/halfLife) + w`,
  stored in Redis as `(value, t0)` and updated atomically by a Lua script (one key, so
  no cross-slot issues). Redis loss resets scores, which fails toward allow.
- Ladder from config, e.g. `watch ≥ 5 (10m)`, `throttle ≥ 10 (15m)`, `block ≥ 20 (1h)`.
  These are example numbers only; docs say to tune privately.
- Escalation: TTL × `escalation_factor^(offence−1)`, capped by `max_ttl`, counting
  prior decisions in `offence_window`.
- Claimed subjects: capped at `watch`. Allowlisted subjects: capped at `watch`, alert.
- Validation at start rejects ladders without a TTL, `max_ttl` above a hard ceiling,
  or a ladder whose first step is `block` (E1).

### Detectors in scope

| Detector | Config | Notes |
|---|---|---|
| `threshold` | per event kind: weight, optional per-window cap | e.g. each `claim.rejected` adds 4 |
| `velocity` | event kinds, subject kind, window, count | Redis `INCR` + `EXPIRE` in one pipeline/Lua; key includes window bucket |
| `pattern` | evidence field names, predicates: `regex` (RE2, linear time), `in_set`, `repeated_char_ratio`, `low_entropy` | generic; "0xdeadbeef" and burn addresses are *config examples*, not code |

---

## 5. Data model (Postgres)

Sketch; types and indexes final in P1 migrations.

```sql
CREATE TABLE events (
  id            uuid PRIMARY KEY,                -- UUIDv7
  source        text NOT NULL,
  kind          text NOT NULL,
  weight        real NOT NULL,
  evidence      jsonb NOT NULL,                  -- redacted, <= 4 KiB, no raw PII
  evidence_ref  text,                            -- opaque pointer into the app
  occurred_at   timestamptz,
  received_at   timestamptz NOT NULL
);
CREATE INDEX ON events (received_at);

CREATE TABLE event_subjects (
  event_id      uuid NOT NULL REFERENCES events(id) ON DELETE CASCADE,
  subject_kind  text NOT NULL,
  subject_hash  bytea NOT NULL,                  -- 32 bytes
  provenance    smallint NOT NULL,               -- 0 claimed, 1 proven
  PRIMARY KEY (event_id, subject_kind, subject_hash)
);
CREATE INDEX ON event_subjects (subject_kind, subject_hash);

CREATE TABLE decisions (
  id            uuid PRIMARY KEY,
  subject_kind  text NOT NULL,
  subject_hash  bytea NOT NULL,
  subject_raw   text,                            -- only while active and needed (IP for deny file / Cloudflare)
  provenance    smallint NOT NULL,
  action        smallint NOT NULL,
  mode          smallint NOT NULL,               -- 0 dry-run, 1 enforce
  score         real NOT NULL,
  offence       int NOT NULL,
  reason        text NOT NULL,
  created_by    text NOT NULL,
  created_at    timestamptz NOT NULL,
  expires_at    timestamptz NOT NULL,
  revoked_at    timestamptz,
  revoked_by    text,
  CONSTRAINT claimed_never_enforced CHECK (provenance = 1 OR action <= 1),  -- T5, [T-15]
  CONSTRAINT expires_after_create  CHECK (expires_at > created_at)
);
CREATE INDEX ON decisions (subject_kind, subject_hash, expires_at);
CREATE INDEX ON decisions (expires_at) WHERE revoked_at IS NULL;

CREATE TABLE decision_evidence (
  decision_id uuid REFERENCES decisions(id) ON DELETE CASCADE,
  event_id    uuid,                              -- no FK: events may be purged by retention first
  rule        text NOT NULL,
  PRIMARY KEY (decision_id, event_id, rule)
);

CREATE TABLE allowlist (
  subject_kind text NOT NULL, subject_hash bytea NOT NULL,
  reason text NOT NULL, added_by text NOT NULL,
  created_at timestamptz NOT NULL, expires_at timestamptz,
  PRIMARY KEY (subject_kind, subject_hash)
);

CREATE TABLE audit_log (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  at timestamptz NOT NULL, actor text NOT NULL, scope text NOT NULL,
  action text NOT NULL, target text, details jsonb, request_id text
);
-- app role: GRANT INSERT, SELECT ON audit_log; no UPDATE/DELETE (R1, [T-20])

CREATE TABLE settings (key text PRIMARY KEY, value jsonb NOT NULL, updated_at timestamptz NOT NULL);
-- holds the kill switch; polled every 2 s and cached in process

-- P3: incidents, incident_events, incident_subjects
```

Two DB roles: `abgard_migrate` (DDL, used only by `migrate`) and `abgard_app`
(DML, restricted on `audit_log`). Retention: per-table `retention` in config, enforced
by a background loop with batched deletes.

`explain <subject>`: the CLI normalizes and hashes the value with the pepper, then
lists decisions, evidence rows, the rules that fired and the contributing events.
The raw value never needs to be stored for this.

---

## 6. Redis keys

All keys carry a TTL (`[T-8]` scans the keyspace in tests and fails on any key
without one). Prefix configurable, default `ag:`. Redis ACL user limited to `~ag:*`.

| Key | Value | TTL |
|---|---|---|
| `ag:d:{kind}:{hash}` | compact decision: action, mode, id, expires | `expires_at − now` |
| `ag:a:{kind}:{hash}` | allowlist marker | entry expiry, or 24 h refreshed by reconcile |
| `ag:s:{kind}:{hash}` | score value + timestamp | time until score decays below ε, capped |
| `ag:v:{rule}:{kind}:{hash}:{bucket}` | counter | window length |
| `ag:n:{keyid}:{nonce}` | replay marker | 2 × timestamp window |
| `ag:rl:{source}:{sec}` | ingest rate counter | 2 s |

Postgres is the source of truth for decisions and allowlist. A reconcile loop (start
+ every 60 s) rewrites `ag:d:` and `ag:a:` from Postgres and deletes stale ones, which
repairs Redis loss, failed writes and tampering (T9).

---

## 7. Read paths and latency budgets

### 7.1 Subject resolution for checks

- **IP:** the auth_request handler reads the client IP from a header that nginx sets
  from its own `$remote_addr` (after nginx's real-IP module has resolved the edge).
  The service trusts that header only when the TCP peer is in `trusted_proxies` and
  the bearer token has scope `check` (S4, S5). Otherwise it walks `X-Forwarded-For`
  right to left, skipping only trusted hops, and falls back to the peer address.
  IPv6 is aggregated to /64 before hashing. Implemented with `net/netip`.
- **Account / device:** `/v1/check` accepts `account` and `device` parameters from the
  app, which is authenticated and attests them. nginx can pass a device-token cookie
  value; that subject is only proven if the token is server-issued and verifiable
  (HMAC-signed device token, verified by abgard). Unverifiable values are ignored
  for enforcement.

### 7.2 `GET /v1/check` (app middleware)

```
app middleware ──(keep-alive HTTP, bearer check-token)──► abgard
  parse + auth           ~50 µs
  hash subjects (HMAC)   ~5 µs per subject
  Redis pipeline: GET ag:a:* + GET ag:d:* for ≤ 4 subjects     1 round trip
  decide: allowlist wins → highest action among enforced, non-expired decisions
  kill switch / per-responder enforce flag → dry-run answers allow + "would" field
response: {"action":"allow|throttle|challenge|block","until":"…","dry_run":false}
```

| Budget | Target |
|---|---|
| Server time p99, Redis on same host/network | ≤ 3 ms |
| Service-side Redis timeout | 25 ms → answer `allow`, increment `abgard_fail_open_total{reason="redis"}` |
| SDK timeout (connect + read) | 50 ms connect, 100 ms total → fail open |
| SDK micro-cache | 1–5 s per subject (configurable); never caches errors |

### 7.3 nginx `auth_request`

**Verified** (nginx.org `ngx_http_auth_request_module`, read 2026-12-10):

- "If the subrequest returns a 2xx response code, the access is allowed. If it returns
  401 or 403, the access is denied with the corresponding error code." Any other
  code "is considered an error".
- The module "is not built by default" and needs `--with-http_auth_request_module`.
- `auth_request_set` can read `$upstream_http_*` from the subrequest response.
- The module's own example uses `proxy_pass_request_body off;` and
  `proxy_set_header Content-Length "";`.
- `error_page code ... [=[response]] uri;` exists, including `= @named` and `=200`
  forms (core module docs). Time units accept `ms` (nginx syntax page).
- `proxy_connect_timeout` and `proxy_read_timeout` default to `60s`.

**Consequence for the brief: the auth endpoint cannot answer 429 directly.** nginx
treats 429 from a subrequest as an error, not as a status for the client. So the
responder answers `204` (allow) or `403` (deny), plus a header
`X-Abgard-Action: throttle|block|challenge`. nginx maps `throttle` to 429 itself:

```nginx
upstream abgard {
    server abgard:8081;          # API listener, internal network only
    keepalive 16;
}

server {
    # ... real_ip config for the edge (set_real_ip_from <edge ranges>; real_ip_header CF-Connecting-IP;)

    location / {
        auth_request      /_abgard;
        auth_request_set  $ag_action $upstream_http_x_abgard_action;
        error_page 403 =  @ag_denied;
        proxy_pass http://app;
    }

    location = /_abgard {
        internal;
        proxy_pass               http://abgard/v1/auth;
        proxy_http_version       1.1;
        proxy_set_header         Connection "";
        proxy_pass_request_body  off;
        proxy_set_header         Content-Length "";
        proxy_set_header         X-Abgard-Client-IP $remote_addr;
        proxy_set_header         X-Abgard-URI $request_uri;
        proxy_set_header         Authorization "Bearer <check token from an include file>";
        proxy_connect_timeout    50ms;
        proxy_send_timeout       50ms;
        proxy_read_timeout       100ms;
        # Fail open: any error or timeout talking to abgard becomes "allow".
        error_page 500 502 503 504 = @ag_fail_open;
    }

    location @ag_fail_open {
        internal;
        return 204;
    }

    location @ag_denied {
        internal;
        if ($ag_action = "throttle") { return 429; }
        return 403;
    }
}
```

**Not verified yet, must be proven by a test in P2 against a real nginx container
before it is documented as working:**

1. That `error_page` inside the internal subrequest location turns an unreachable or
   timed-out abgard into a 2xx for the auth decision. The nginx docs do not state
   how `error_page` behaves inside an `auth_request` subrequest. If it does not work, the
   fallback is `error_page 500 = @app_passthrough` in the protected location, which
   re-proxies to the app (nginx-generated 500s only, because `proxy_intercept_errors`
   is off by default). Both variants will be tested ([T-11]).
2. Whether the `error_page 403` mapping preserves `$ag_action` in the named location.
3. Whether the official `nginx` Docker image and nginx.org packages include the
   `auth_request` module. I haven't verified this; P2 checks `nginx -V`.

Budgets for auth_request:

| Budget | Target |
|---|---|
| abgard handler p99 | ≤ 2 ms (same Redis pipeline as §7.2, ≤ 2 subjects) |
| Added latency per request, p99, keep-alive | ≤ 5 ms |
| nginx connect / read timeout | 50 ms / 100 ms → fail open |
| Saturation | handler concurrency limit; overflow answers `204` immediately (D4) |

nginx does not cache `auth_request` results by default. Caching with `proxy_cache`
on the auth location is possible but delays revokes; not in the first version.

**Alerting when fail-open happens.** The brief says "the service raises an alert", but
an unreachable service cannot. Fail-open is made visible from outside instead:
- nginx: `log_format` includes `$ag_action` and `$upstream_status` for the subrequest;
  a missing action means fail-open.
- Prometheus `up{job="abgard"}` and `abgard_redis_up` alerts.
- Laravel SDK counts fail-opens and reports them on the next successful call.
- When abgard itself fails open because Redis is down, it does raise the alert
  through the notifier (P3) and metrics.

### 7.4 Deny-file fallback enforcer

`Sync(active)` renders an nginx `geo` include from active, enforced, `ip`-kind `block`
decisions:

```nginx
# generated by abgard — do not edit. 2026-12-10T12:00:00Z, 3 entries
203.0.113.7      1;
2001:db8:1:2::/64 1;
```

Write to a temp file in the same directory, `fsync`, `rename` (atomic on POSIX), then
optionally run a configured reload command (`nginx -s reload` via a separate,
documented mechanism; abgard does not need root). Values are validated with
`net/netip` before rendering, so nothing user-supplied can inject nginx syntax.
Empty list renders a valid empty file. Dry-run mode writes to a `.dryrun` path.

---

## 8. Authentication and authorization

| Caller | Credential | Scope | Listener |
|---|---|---|---|
| Source (app SDK) | per-source HMAC key (`key_id`, secret ≥ 32 bytes) | `ingest` | API |
| App middleware, nginx | bearer token | `check` | API |
| Operator, CLI write commands | bearer token | `admin:read`, `admin:write` | admin (127.0.0.1) |
| Dashboard | login with admin token → session cookie + CSRF token | per token | admin |

Signature: `HMAC-SHA256(secret, method "\n" path "\n" timestamp "\n" nonce "\n" hex(sha256(body)))`,
headers `AG-Key-Id`, `AG-Timestamp`, `AG-Nonce` (≥ 16 random bytes), `AG-Signature`.
Tokens are compared as SHA-256 digests with `crypto/subtle`. Secrets load from env vars
or `*_FILE` paths; startup fails if a secret is shorter than 32 bytes.

---

## 9. Failure behaviour

| Failure | Check paths | Ingest | Decisions | Alert |
|---|---|---|---|---|
| Redis down | allow (fail open) | 503: replay protection unavailable | none made | metrics + notifier |
| Postgres down | unaffected (cache serves until TTL) | 503 | none made (fail safe) | metrics + notifier |
| Both down | allow | 503 | none | external (`up`, nginx log) |
| abgard down | nginx / SDK fail open | SDK drops or buffers (bounded) | none | external |
| Redis write fails after PG commit | stale until reconcile (≤ 60 s) | ok | consistent in PG | metric |
| Config invalid | process does not start | | | |

Trade-off to confirm: rejecting ingest while Redis is down loses events from that
window. The alternative, an in-process nonce cache, weakens replay protection when
more than one instance runs. I chose rejection because security wins.

---

## 10. Privacy

- Subject hashing with a keyed HMAC (pepper from a secret file). Hashes are stable, so
  linkage works across events without raw values.
- Raw values persisted only in `decisions.subject_raw`, only for kinds an enabled
  enforcer needs (IP), and nulled on expiry or revoke (I4).
- Evidence is a config-allowlisted set of fields, truncated, with no raw subject values.
- Retention per table, defaults short (example: events 30 days, decisions 180 days,
  audit log 1 year) and documented as the operator's decision.
- Logs: `log/slog` JSON, redacting handler; subjects logged as hash prefixes.
- A GDPR section in the docs (P5): legitimate interest for security processing,
  retention, data subject requests via `explain`/delete by subject hash, the pepper as
  a pseudonymisation key.

---

## 11. Dependencies

Standard library first. Everything below is built from stdlib: HTTP server and routing
(`net/http` method+path patterns), HMAC, `net/netip`, `log/slog`, `html/template`,
`embed` for migrations, `flag` for the CLI, a small migration runner, and the
Prometheus text exposition format written by hand (it is a simple text format, and
this avoids `client_golang` and its tree).

Candidates that need your approval before P1. Registry data gathered 2026-12-10 from
pkg.go.dev and the repos' `go.mod` on master (not the tagged version, so re-checked
with `go list -m` before adding):

| Module | Purpose | Latest | Licence | Repo / owner | Imported by | Direct deps (master go.mod) |
|---|---|---|---|---|---|---|
| `github.com/jackc/pgx/v5` | Postgres driver + pool | v5.13.0 (2026-11-11) | MIT | github.com/jackc/pgx, owner `jackc` | 12,108 modules | `jackc/pgpassfile`, `jackc/pgservicefile`, `jackc/puddle/v2`, `golang.org/x/sync`, `golang.org/x/text` (+ testify, test only) |
| `github.com/redis/go-redis/v9` | Redis client | v9.24.1 (2026-11-27) | BSD-2-Clause | github.com/redis/go-redis, owner org `redis` | 16,692 modules | `cespare/xxhash/v2`, `zeebo/xxh3`, `golang.org/x/sys`, indirect `klauspost/cpuid/v2` (+ bsm/ginkgo, bsm/gomega for tests) |

Notes:
- pgx versions v5.9.0 and v5.9.1 are tagged with GO-2026-5004 (SQL injection via
  placeholder confusion) on pkg.go.dev; versions ≤ v5.8.0 carry GO-2026-4771/4772. Use
  the newest version and let `govulncheck` gate it. I haven't verified the fix details.
- Not needed: `prometheus/client_golang` (Apache-2.0, v1.25.0; would add its own tree),
  YAML libraries (see open question on config format), router or CLI frameworks.
- Test-only, later and separately approved: a containers library for integration
  tests, or plain `docker compose` driven by the test script (no Go dependency). I
  prefer the latter.
- Tools (not module dependencies): `staticcheck`, `govulncheck`. Also shown for
  approval before installing.

Go toolchain: latest stable is **go1.27.5** (released 2026-12-08, go.dev). Go
supports the two newest major releases (1.27, 1.26). go-redis master requires
`go 1.26.0`. Proposal: `go 1.26` in `go.mod` as the minimum, CI on 1.26 and 1.27,
releases built with the newest 1.27.x.

Docker is not installed on this machine (checked 2026-12-10). Integration tests
against Postgres, Redis and nginx need it.

---

## 12. Later adapters (not built now)

| Later | Fits as |
|---|---|
| Log tailing, DB polling, Redis stream, CrowdSec | `Source` + `Normalizer` |
| SQLite | `EventStore`/`DecisionStore`/`AllowlistStore`/`AuditLog` |
| Cloudflare Lists (P4) | `Enforcer.Sync`: desired state = active enforced IP blocks |
| CrowdSec LAPI | `Enforcer` |
| gRPC | `Responder` |
| Express, Symfony SDKs | clients of the same HTTP API |

**Cloudflare Lists facts for P4** (verified 2026-12-10 against developers.cloudflare.com):
- Account-scoped endpoints under `/accounts/{account_id}/rules/lists/{list_id}/items`:
  `GET` (cursor pagination, `per_page` ≤ 500), `POST` (append/update, never deletes),
  `PUT` (replace all items), `DELETE` (by item **id**, not IP).
- Item mutations are asynchronous: they return `operation_id`, polled at
  `/accounts/{account_id}/rules/lists/bulk_operations/{operation_id}` with status
  `pending|running|completed|failed`. The docs conflict on whether a second operation
  is queued or rejected while one is pending; the enforcer will assume "rejected" and
  serialize.
- Token permission: **Account Filter Lists Edit** (write), **Account Filter Lists
  Read** (read-only). No zone permission needed for item operations. Create-list
  permission not verified.
- Limits: Free 1 custom list, 10,000 items across lists; Pro and Business 10 lists /
  10,000 items; Enterprise 1,000 lists / 500,000 items. IPv4 CIDR /8–/32, IPv6
  /12–/128. Item `comment` ≤ 500 characters.
- Rate limits: 1,000,000 item modifications and 30,000 modifying requests per 12 h;
  general API 1,200 requests / 5 min per user; 429 while a write is processing.
- Design consequence: reconcile with `PUT` (replace all) from the full desired set,
  which makes the edge list equal active decisions by construction, and cap the list
  size below the plan limit with an alert.

---

## 13. Verification status of external facts

| Fact | Status | Source |
|---|---|---|
| auth_request status semantics, build flag, `auth_request_set` | verified | nginx.org module docs |
| `error_page` syntax, `ms` time units, proxy timeout defaults | verified | nginx.org core, proxy and syntax docs |
| `error_page` inside an auth_request subrequest gives fail-open | **not verified**: P2 test | — |
| auth_request module in official nginx image | **not verified**: P2 `nginx -V` | — |
| pgx / go-redis versions, licences, importers, deps | verified (cached registry pages, master go.mod) | pkg.go.dev, GitHub |
| Go 1.27.5 latest; two-release support policy | verified | go.dev release and security policy |
| Cloudflare Lists API, permissions, limits | verified with the doc conflict noted | developers.cloudflare.com |
| Atomic `rename` for the deny file | standard POSIX behaviour; not re-verified with a source | — |
| Latency targets | design targets, not measured | — |
