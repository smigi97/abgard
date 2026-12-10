# ADR 0012: Laravel SDK fails open, reports after the response, caches hashed keys

Status: accepted, 2026-12-10 (P2)

## Decision
- `check()` uses 50 ms connect and 150 ms total timeouts. Any error, non-200 status or
  unexpected body is allow. Answers are cached for 2 s under a SHA-256 key of the
  subjects; errors are never cached.
- `report()` runs in `app()->terminating()` for web requests, so users never wait for
  abgard; console commands report at once. Failures are logged without secrets.
- The signer is framework-free and checked against the shared test vector.
- Runtime dependencies are only `illuminate/*` 12 or 13. Dev-only: orchestra/testbench
  and phpunit, never shipped.

## Consequences
An abgard outage never breaks the app. A report lost on failure is not retried, which
suits abuse signals: missing one event only lowers a score.
