# ADR 0010: nginx fails open with error_page plus a local backup upstream

Status: accepted, 2026-12-10 (P2)

## Context
The nginx docs do not say how `error_page` behaves inside an `auth_request`
subrequest location, and `max_fails` is ignored when an upstream has one server.

## Decision
- `error_page 500 502 503 504 = @abgard_fail_open` (returns 204) in the subrequest
  location, 50 ms connect and 100 ms read timeouts.
- `server <abgard> max_fails=1 fail_timeout=5s;` plus `server 127.0.0.1:8091 backup;`,
  a local server that always returns 204.
- The upstream is an IP address, not a DNS name, so nginx starts without abgard.

## Consequences
Proven by `test/e2e`: abgard stopped (first request 53 ms, then under 2 ms), frozen
(102 ms), Redis down, all fail open; blocks and throttles work when abgard is up.
The backup also answers during deliberate abgard restarts.
