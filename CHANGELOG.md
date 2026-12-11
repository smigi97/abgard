# Changelog

All notable changes are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- Laravel SDK: blocked and throttled API requests get JSON (`{"message": ...}`), with
  configurable messages (`abgard.messages`). The SDK is also published on its own as
  `smigi97/abgard-laravel`.
- Laravel SDK 0.2.0: `report_queue` sends reports through the app's queue
  (`SendReport` job, 3 tries with backoff, signed when it runs) so reports survive an
  abgard restart; reports carry `occurred_at`; `Client::send()` separates retryable
  failures (network, 429, 5xx) from permanent ones.

### Fixed
- Config defaults for `raw_subject_kinds` and `auto_allowlist_kinds` only name kinds the
  config declares, so a deployment without an `account` kind (found while installing
  the SDK in a Laravel app without user accounts) no longer fails validation.

## [0.1.0] - 2026-12-10

First public version.

### Added
- Pipeline: signed ingest (HMAC-SHA256, timestamp window, replay cache, per-source rate
  limit, size and depth limits), JSON-mapping normalizer, threshold, velocity and
  fabricated-value detectors, decaying scores, ladder with escalation on repeat
  offences.
- Block-poisoning protection: subjects are proven or claimed; claimed subjects never
  get more than `watch`, enforced in the engine and by a Postgres constraint.
- Stores: Postgres (embedded migrations, append-only audit log, separate owner and app
  roles) and Redis (every key expires; ACL-friendly scripts).
- Responders: `GET /v1/check` for apps, `GET /v1/auth` for nginx `auth_request`; both
  fail open.
- Enforcers: nginx deny file (atomic `geo` include) and Cloudflare Lists
  (reconciliation against a dedicated list).
- Incidents, Slack-compatible webhook alerts (incident and dependency transitions),
  server-rendered dashboard, admin API and CLI, `replay --dry-run`.
- Dry-run by default, per-responder and per-enforcer enforcement flags, global kill
  switch.
- Laravel SDK (`sdk/laravel`): `abgard_report()`, fail-open check middleware.
- Container image (distroless, non-root), example compose stack, nginx config with
  tested fail-open.
- Attack-replay demo of the presale incident (`demo/presale-attack`).
