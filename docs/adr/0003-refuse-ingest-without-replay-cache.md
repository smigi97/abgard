# ADR 0003: Refuse ingest while the replay cache is unavailable

Status: accepted, 2026-12-10 (P1). Trade-off confirmed by the owner in Phase 0 review.

## Context
Nonces live in Redis. Without Redis a captured signed request could be replayed within
the timestamp window. An in-process nonce cache works only for a single instance.

## Decision
`POST /v1/events` returns 503 when the nonce cannot be recorded. Nonces are recorded
only after the signature verifies, so unauthenticated callers cannot fill the cache.

## Consequences
Events sent during a Redis outage are lost unless the SDK buffers them (P2 SDK work).
Checks are unaffected: they fail open.
