# abgard

**Self-hosted abuse detection and enforcement for web apps.** Your app reports what
went wrong ("this payment hash does not exist", "this login failed"); abgard scores it,
decides on expiring countermeasures, and enforces them at nginx, in your app, or at
the Cloudflare edge. Every decision is explainable, reversible, and fails open.

Written in Go, standard library first (two dependencies: `pgx` and `go-redis`).
Licensed under Apache-2.0.

> abgard was built after a crypto presale was hit by scripted fake payment
> confirmations: fabricated wallets and well-formed transaction hashes that never
> existed on-chain. The [attack-replay demo](demo/presale-attack/) replays that
> pattern and shows what gets blocked and what does not.

## How it works

```mermaid
flowchart LR
    client([Client]) --> nginx[nginx<br/>auth_request]
    nginx -- "1 · blocked?" --> abgard
    nginx -- "2 · allowed" --> app[Your app]
    app -- "3 · signed report<br/>(claim.rejected …)" --> abgard
    subgraph abgard [abgard]
      direction TB
      ingest[Ingest + normalize] --> detect[Detectors] --> score[Decaying score<br/>+ ladder] --> decide[Decisions]
      decide --> incidents[Incidents]
    end
    abgard <--> stores[(Postgres<br/>Redis)]
    decide -. deny file .-> nginx
    decide -. IP list .-> cf[Cloudflare edge]
    incidents -. webhook .-> chat[Slack / alerts]
```

1. nginx asks abgard about every request (about 1 ms, keep-alive). If abgard or Redis
   is down or slow, nginx lets the request through.
2. Your app does its normal work.
3. When the app sees abuse, it sends a signed report. Only the app knows that a hash
   is fake; abgard turns those facts into scores and decisions (`watch`, `throttle`,
   `challenge`, `block`), each with a reason, evidence and an expiry.

Blocking is noise reduction, not the fix: the app must still refuse to act on
unverified claims. abgard makes each attempt cost the attacker more.

## Security properties

- **No block poisoning.** Values from request bodies (a wallet, an email) are
  *claimed*: they raise scrutiny but can never be throttled or blocked. Only *proven*
  subjects (the client IP from trusted proxies, an authenticated account) can. Enforced
  in the engine and by a database constraint.
- **Fail open for availability, fail safe for state.** An outage never blocks traffic
  and never writes half a decision; it raises an alert.
- **Authenticated everything.** HMAC-signed ingest with replay protection; scoped
  bearer tokens; admin listener on loopback; every admin action audited before it runs.
- **Dry-run by default**, separate enforcement flags per responder and enforcer, and a
  global kill switch.
- **Privacy:** identifiers are stored as keyed hashes; raw IPs only while a block is
  active; no identifiers in logs or alerts. See [docs/privacy.md](docs/privacy.md).
- Threat model: [docs/threat-model.md](docs/threat-model.md). Every requirement there
  has a test that tries to break it.

## Quick start

Needs Docker.

```bash
cd deploy/compose
./gen-secrets.sh                 # or .\gen-secrets.ps1 on Windows
docker compose up -d --build --wait
curl -i http://127.0.0.1:8080/   # nginx -> abgard -> demo app
```

The stack runs Postgres, Redis, abgard (dry-run), and nginx with the live check and
the deny-file fallback. Admin CLI:

```bash
docker compose exec -e ABGARD_ADMIN_TOKEN_FILE=/run/secrets/abgard_token_ops \
  abgard /abgard blocks list
```

Replay the presale attack against the example policy, without any infrastructure:

```bash
go run ./demo/presale-attack/gen > /tmp/events.ndjson
go run ./cmd/abgard replay --dry-run -config demo/presale-attack/config.json /tmp/events.ndjson
```

## Integrate

| From | How |
|---|---|
| Any language | Signed `POST /v1/events`, `GET /v1/check`: [docs/protocol.md](docs/protocol.md) (Go, Python, Node, PHP examples and a shared test vector) |
| nginx | `auth_request` with tested fail-open, plus a `geo` deny file: [docs/nginx.md](docs/nginx.md) |
| Laravel 12/13 | `sdk/laravel`: `abgard_report()` and the `abgard` middleware: [sdk/laravel/README.md](sdk/laravel/README.md) |
| Cloudflare | Keeps a dedicated IP list equal to active blocks: [docs/cloudflare.md](docs/cloudflare.md) |

## Operate

- Configuration: [docs/config.example.json](docs/config.example.json) (numbers are
  examples: tune them privately).
- CLI: `abgard blocks list`, `explain`, `unblock`, `allowlist add|remove`,
  `killswitch`, `incidents list|show`, `replay --dry-run`.
- Dashboard, incidents and alerts: [docs/dashboard.md](docs/dashboard.md).
- Metrics: Prometheus text format on `/metrics` (admin listener, token required).
- Background (abuse patterns, verifier pitfalls, principles): [docs/background.md](docs/background.md).
- Design: [docs/architecture.md](docs/architecture.md), decisions in [docs/adr/](docs/adr/),
  phase reports in [docs/reports/](docs/reports/).

## Extending

Every pipeline stage is an interface in [`internal/core`](internal/core/interfaces.go):
sources, normalizers, detectors, stores, caches, responders, enforcers, notifiers.
New adapters register by name and need no core changes.

## Status

0.1.0, first public version. Built and tested on Go 1.27, Postgres 18, Redis 8,
nginx 1.29. See [CHANGELOG.md](CHANGELOG.md), [SECURITY.md](SECURITY.md) and
[CONTRIBUTING.md](CONTRIBUTING.md).

## Licence

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
