# abgard: threat model (Phase 0)

Status: draft for review, 2026-12-10. Nothing here is implemented yet.

This document covers threats **to abgard itself** and the **abuse cases it must
handle for the apps it protects**. `architecture.md` describes the design that answers
them. Each control marked **[T-n]** must get a test that tries to break it.

---

## 1. Scope and assumptions

abgard is a self-hosted Go service. Apps report facts to it, it scores them,
decides on expiring countermeasures and answers "is this request allowed?" for nginx
and app middleware.

Assumptions. If any is false, the model has to be revisited:

- A1. abgard, Postgres, Redis and nginx run on hosts or a private Docker network
  that the operator controls. Postgres and Redis are **not** reachable from the internet.
- A2. The edge (Cloudflare or another proxy) is configured so that the origin only
  accepts traffic from it, or nginx's real-IP config lists the edge ranges exactly.
- A3. The protected app is honest but may be buggy. It is a trusted reporter **for the
  facts it has proven** (session account, its own resolved client IP), not for values
  copied from request bodies.
- A4. Secrets (HMAC keys, admin tokens, subject-hash pepper, DB passwords) are delivered
  by environment variables or files, with OS permissions limiting who can read them.
- A5. The operator applies Go, Postgres, Redis and nginx security updates.

---

## 2. Assets

| # | Asset | Why it matters | Worst outcome |
|---|---|---|---|
| AS1 | **Availability of the protected apps** | abgard sits on their request path | A bug, outage or attacker makes abgard block everyone |
| AS2 | **Decision integrity** | Who is blocked, throttled, allowed | Innocent users blocked (block poisoning), attackers allowlisted |
| AS3 | **Ingest credentials** (per-source HMAC keys) | Anyone holding one can feed events | Forged events create or suppress decisions |
| AS4 | **Admin credentials** | Revoke, allowlist, kill switch | Attacker unblocks themselves or disables enforcement |
| AS5 | **Subject-hash pepper** | Keys every hashed identifier | Leak allows offline dictionary attacks on hashed IPs, emails, wallets |
| AS6 | **Personal data** (raw IPs in active decisions, evidence) | GDPR, user trust | PII leak through API, logs, backups or dashboard |
| AS7 | **Audit log** and decision history | Explainability, incident response | Tampered or missing history; wrong conclusions |
| AS8 | **Detection configuration** (thresholds, patterns) | Public thresholds teach attackers to stay below them | Attackers tune just under limits |
| AS9 | **Integrity of the build and dependencies** | Supply chain | Malicious code runs inside the request path |

---

## 3. Actors

| Actor | Trust | Capability |
|---|---|---|
| Anonymous internet client | None | Any HTTP request to the protected app; controls every header except the TCP peer seen by the edge; rotates IPs (residential proxies, IPv6) cheaply |
| Authenticated app user | Low | Same, plus a real session and account id |
| Malicious user targeting a victim | None | Knows a victim's wallet, email or IP; wants the victim blocked |
| Protected app (source) | Medium | Holds an HMAC key; trusted for attested subject kinds only |
| nginx | Medium-high | Calls `auth_request` from a configured peer address |
| Operator / admin | High | Admin token with scopes |
| Compromised host neighbour (another container on the same network) | None | Can reach internal ports if the network is shared |
| Dependency or build-chain attacker | None | Tries to get code into the binary |

---

## 4. Trust boundaries

```
 Internet ──TB1──► Edge (Cloudflare) ──TB2──► nginx ──TB3──► Protected app ──TB4──► abgard API listener
                                               │                                        ▲
                                               └──────────── auth_request ─────TB5──────┘
 Operator ──TB6──► abgard admin listener (loopback / internal only)
 abgard ──TB7──► Postgres, Redis (private network, own credentials)
 abgard ──TB8──► Outbound: webhook notifier, later Cloudflare API
 Developer ──TB9──► Go module proxy / GitHub (dependencies, CI, releases)
```

| Boundary | What crosses | Control |
|---|---|---|
| TB1 | Client requests, any headers | Edge WAF; origin accepts edge only (A2) |
| TB2 | Requests with `CF-Connecting-IP` / `X-Forwarded-For` | nginx `set_real_ip_from` lists edge ranges only |
| TB3 | Request plus nginx-resolved `$remote_addr` | App's own trusted-proxy config |
| TB4 | Signed events, check calls | HMAC per source, timestamp window, nonce replay cache, scopes, size caps, rate limit |
| TB5 | Subrequest headers from nginx | Peer CIDR allowlist **and** a bearer token set by nginx; internal listener |
| TB6 | Admin commands | Separate listener on loopback by default, scoped tokens, rate limit, audit log |
| TB7 | SQL, Redis commands | Separate DB roles; Redis ACL user, TLS optional; no public ports |
| TB8 | Outbound HTTP | Fixed URLs from config only; no URL ever taken from event data (no SSRF) |
| TB9 | Source code, modules | Approval per dependency, `go.sum`, `govulncheck`, pinned CI actions, signed tags |

---

## 5. STRIDE: threats to abgard itself

ID format: S (spoofing), T (tampering), R (repudiation), I (information disclosure),
D (denial of service), E (elevation of privilege).

### 5.1 Ingest API (`POST /v1/events`)

| ID | Threat | Control | Test |
|---|---|---|---|
| S1 | Attacker forges events without a key | HMAC-SHA256 over method, path, timestamp, nonce and body hash; constant-time compare; unknown key id → 401 with no detail | [T-1] unsigned, wrong key, wrong path, body altered after signing |
| S2 | Replay of a captured signed request | Timestamp window (default ±60 s), nonce stored with `SET NX` and a TTL longer than the window | [T-2] same request twice; old timestamp; future timestamp |
| S3 | Source A's key used to send events as source B | Source identity comes **only** from the key id, never from the body | [T-3] body claims another `source` |
| T1 | Source sends attacker-controlled values as if proven (block poisoning) | Each source has an `attests` list (e.g. `ip`, `account`). Subjects outside it are stored as **claimed**. Claimed subjects can never get `throttle` or `block` ([T-4], see §6.1) | [T-4] 1,000 events with a victim's wallet: victim not blocked |
| T2 | Oversized or deeply nested JSON exhausts memory | `http.MaxBytesReader` (default 64 KiB), streaming decoder with depth and key-count limits, max subjects per event, max evidence size | [T-5] fuzz the parser; 10 MB body; 10,000-deep nesting |
| T3 | Control characters or newlines injected into logs or the dashboard | Validate kinds and subject kinds against config; escape on output; structured logging only (`log/slog` JSON) | [T-6] fuzz normalizer; `\n`, `\x1b`, `<script>` in fields |
| D1 | Event flood from one source (stolen key or buggy app) | Per-source token bucket (events/s), per-subject key caps, 429 to the source | [T-7] exceed rate; check other sources still accepted |
| D2 | High-cardinality subjects bloat Redis (attacker rotates wallets, IPv6 addresses) | IPv6 aggregated to /64; every key has a TTL; per-rule caps on tracked subjects; claimed-subject counters only short-lived | [T-8] 100,000 random wallets: memory bounded; every key has TTL |
| I1 | Error messages reveal configuration (valid key ids, thresholds) | Generic errors to callers; detail only in server logs | [T-1] |

### 5.2 Check path (`GET /v1/check`, nginx `auth_request`)

| ID | Threat | Control | Test |
|---|---|---|---|
| S4 | Spoofed `X-Forwarded-For` makes the service attribute a request to another IP | The service never trusts a forwarding header unless the TCP peer is in `trusted_proxies`; walk right-to-left, skipping trusted hops only | [T-9] spoofed XFF cannot block or unblock another IP |
| S5 | A neighbour container calls the auth endpoint with forged client-IP headers | Auth endpoint accepts only configured peer CIDRs **and** a bearer token with scope `check` | [T-10] wrong peer, missing token |
| D3 | abgard, Redis or the network is slow or down, so nginx blocks everything | **Fail open:** nginx maps subrequest errors and timeouts to allow (see architecture §7.3, behaviour still to be proven by a test); service-side Redis timeout returns allow; metrics and an external alert | [T-11] stop the service, stop Redis, add latency: traffic still passes; fail-open counter increments |
| D4 | Attacker floods checks to slow the service | Check is O(1): one Redis pipeline; no Postgres on the hot path; concurrency limit with immediate "allow" when saturated | [T-12] load test; saturation returns allow, not error |
| I2 | Check answers leak whether someone is blocked or why | `/v1/check` requires a `check` token; answers carry action and expiry only, never reason or evidence | [T-13] |
| T4 | Stale cache keeps a revoked block alive | Revoke deletes the Redis key after the DB commit; reconcile loop repairs; every key has a TTL no longer than the decision | [T-14] revoke, then check within 1 s |

### 5.3 Scoring and decisions

| ID | Threat | Control | Test |
|---|---|---|---|
| T5 | Block poisoning via claimed identifiers | Provenance is part of the `Subject` type; policy caps claimed subjects at `watch`; Postgres CHECK constraint enforces the same rule as a second line | [T-4], [T-15] insert a claimed `block` directly: DB rejects |
| T6 | Shared IPs (CGNAT, offices, universities) get blocked for one abuser | Short TTLs, decay, escalation only on repeat offences, allowlist, dry-run first, IPv6 /64 not wider | Covered by policy unit tests |
| T7 | Allowlist laundering: attacker makes one cheap real purchase to become allowlisted | Auto-allowlist only for proven `account` subjects, with expiry; IP allowlisting is manual only; allowlisted subjects are still scored and alerted, just not auto-blocked | [T-16] |
| T8 | Clock skew or manipulation affects decay and TTL | Injectable `Clock`; all times from server clock in UTC; event `occurred_at` is evidence only, scoring uses receive time | Fake-clock tests |
| E1 | Rule misconfiguration blocks everyone | Dry-run by default per enforcer; global kill switch; config validation at start (e.g. reject a ladder whose first step is `block`); `replay --dry-run` before changes | [T-17] kill switch stops enforcement within one poll interval |

### 5.4 Admin API, CLI and dashboard

| ID | Threat | Control | Test |
|---|---|---|---|
| S6 | Unauthenticated admin access | Separate listener bound to `127.0.0.1` by default; bearer tokens stored as SHA-256 hashes; scopes `admin:read`, `admin:write` | [T-18] no token, read token on write endpoint |
| S7 | CSRF against the dashboard | Dashboard uses a session cookie (`SameSite=Strict`, `HttpOnly`, `Secure` when TLS) plus a CSRF token on every POST; no CORS | [T-19] |
| R1 | Admin denies having unblocked someone | Append-only `audit_log` (app DB role has INSERT/SELECT only); every action records actor, scope, target, reason, request id | [T-20] UPDATE/DELETE on audit_log fails for the app role |
| D5 | Brute force on admin tokens | Rate limit per peer; 256-bit random tokens | [T-18] |
| I3 | Dashboard XSS through event data | `html/template` contextual escaping only; strict CSP; no inline script | [T-6] |

### 5.5 Storage, secrets and outbound calls

| ID | Threat | Control | Test |
|---|---|---|---|
| I4 | Postgres dump leaks PII | Subjects stored as `HMAC-SHA256(pepper, kind‖value)`; raw value only for active decisions whose enforcer needs it (IP); a job nulls raw values on expiry or revoke; retention per table | [T-21] after expiry, no raw IP remains |
| I5 | Pepper leaks with the DB | Pepper is a secret file, not stored in the DB; documented rotation (breaks linkage, by design) | Docs |
| I6 | Secrets in logs | `slog` handler redacts known secret fields; tokens never logged; startup prints key **ids** only | [T-22] grep logs in tests |
| T9 | Redis tampered or flushed | Postgres is the source of truth; reconcile rebuilds Redis; Redis ACL user limited to the `ag:` prefix | [T-23] FLUSHALL then reconcile |
| D6 | Postgres down | No new decisions (fail safe), existing cached decisions still served until TTL, ingest returns 503, alert | [T-24] |
| D7 | Redis down | Checks allow; ingest returns 503 (replay protection unavailable, see architecture §9); alert | [T-11], [T-24] |
| I7 | SSRF via notifier or future Cloudflare adapter | Outbound URLs only from config; no redirects followed to other hosts; timeouts | [T-25] |
| E2 | Container escape impact | Distroless non-root image, read-only root FS, no shell, dropped capabilities | Compose file review |

### 5.6 Supply chain

| ID | Threat | Control |
|---|---|---|
| T10 | Hallucinated or typo-squatted module | Every dependency shown with registry data and approved by the owner before `go get`; standard library preferred |
| T11 | Compromised upstream release | `go.sum` committed; module proxy checksum DB (default `GOSUMDB`); `govulncheck` in CI; minimal dependency count |
| T12 | Compromised CI action | Actions pinned by commit SHA; least-privilege `GITHUB_TOKEN` |
| T13 | Release tampering | Signed tags; reproducible build flags (`-trimpath`, `-buildvcs`) |

---

## 6. Abuse cases abgard must handle for protected apps

### 6.1 Block poisoning (the central design constraint)

An attacker submits a victim's wallet, email or account id in a request body many
times, hoping the victim gets blocked. **Rule:** a subject whose value came from an
attacker-controlled field is *claimed*. Claimed subjects:

- can reach at most `watch` (flagged, visible in explain, raises scrutiny on linked
  proven subjects), never `throttle`, `challenge` or `block`;
- contribute their weight to the **proven** subjects of the same event, i.e. the IP or
  account that sent them. This is the real signal: one IP submitting 50 fabricated
  wallets.

Proven subjects are only: the client IP resolved through trusted proxies, an account
id from the app's authenticated session, or a server-issued device token. A source is
trusted to prove a subject kind only if its config lists it under `attests`.

### 6.2 Abuse classes from the research notes

| Class | Event kinds an app would report (examples) | Detector | Typical decision |
|---|---|---|---|
| Fake confirms / denial of inventory (OAT-021) | `claim.unverified`, `claim.rejected` | threshold-per-kind, velocity | throttle → block on IP/account |
| Fabricated values probing (OAT-014/004) | any event with `evidence.fields` | fabricated-value patterns (low entropy, repeated nibbles, known sentinel values from config) | adds weight to the sender |
| Tolerance-edge amounts | `payment.band_edge` | velocity on proven subject | watch → alert |
| Credential stuffing (OAT-008) | `auth.failed` | velocity per IP and per account | throttle |
| Account creation farming (OAT-019) | `account.created` | velocity per IP / device | challenge |
| Cost inflation (API4) | `cost.spent` with weight = cost units | threshold per window | throttle |
| Spam / skewing (OAT-016/017) | `form.submitted`, `track.event` | velocity | throttle |
| IP rotation | many IPs, same account or device | per-account score accumulates regardless of IP | block on account, not IP |

abgard does **not** verify payments. The app decides what is unverified and
reports it. Section 3 of the research (finality, fake tokens, receipts) stays in the
app's verifier.

### 6.3 Abuse aimed at abgard's own outputs

| Case | Control |
|---|---|
| Alert flooding through the notifier | Incident grouping, dedupe key, per-notifier rate limit and digest mode |
| Learning thresholds by probing | Generic responses (`throttle`/`block` without reason), no `Retry-After` precision beyond the TTL bucket, thresholds kept private |
| Using decisions to block a whole CGNAT range | No automatic aggregation wider than IPv6 /64 or IPv4 /32 |

---

## 7. Out of scope

- Verifying business claims (on-chain payments, uploads, referrals). Apps do this.
- Bot fingerprinting, CAPTCHA or Turnstile itself. abgard can return `challenge`;
  the app or edge runs the challenge.
- Volumetric DDoS. That belongs to the edge.
- Protecting a deployment where Postgres or Redis are exposed to the internet.
- A compromised host running abgard (root on the box wins).
- Multi-tenant isolation between untrusted tenants. Sources are separated by key and
  config, but all sources are assumed to belong to one operator.
- Later adapters (log tailing, CrowdSec, SQLite, gRPC, other SDKs) until they are built.

---

## 8. Residual risks to accept or decide

1. **Fail open is exploitable.** An attacker who can take abgard or Redis down
   bypasses enforcement. Accepted by the brief; mitigated by alerts and by the app's
   own root-cause fixes.
2. **Shared IPs.** IP blocks will sometimes hit innocent users behind CGNAT. Mitigated
   by short TTLs and accounts as the preferred subject.
3. **"The service raises an alert" when it is unreachable** cannot come from the
   service itself. Alerts for that case must come from outside (Prometheus `up`,
   nginx log counter, SDK fail-open counter). See architecture §7.3.
4. **Ingest during a Redis outage** is rejected because replay protection is down.
   Events from that window are lost unless the SDK buffers them. Security over
   completeness; the user should confirm.
