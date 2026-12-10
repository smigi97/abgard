# ADR 0005: Admin actions are audited before they run; the CLI uses the admin API

Status: accepted, 2026-12-10 (P1)

## Decision
- Each admin route has a side-effect-free `parse` step and a `run` step. The audit
  record (actor, scope, action, subject hash, reason, request id) is written between
  them. If it cannot be written, the request fails with 503 and nothing changes.
- Raw subject values travel in request bodies, never URLs, and the audit log stores
  the hash only.
- The CLI's commands all go through the admin API, so they share one authentication
  and audit path. The CLI never needs the pepper or database credentials.
- `audit_log` is append-only by trigger (UPDATE, DELETE, TRUNCATE raise).

## Consequences
Admin writes are unavailable during a Postgres outage, which is the fail-safe direction.
Purging old audit rows needs a deliberate privileged migration.
