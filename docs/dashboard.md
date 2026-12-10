# Dashboard and alerts

## Dashboard

Server-rendered pages on the **admin listener** at `/ui/`: overview (active
decisions, open incidents, top subjects in 24 h, kill-switch state), active
decisions, incidents with timeline and subjects, and explain. Actions: revoke a
decision and allowlist a subject (`admin:write`).

- Log in with an admin token (`admin:read`, plus `admin:write` for actions). The
  token is exchanged for a session cookie: `HttpOnly`, `SameSite=Strict`, `Secure`,
  `Path=/ui`; 8 h maximum, 30 min idle (`dashboard.session_ttl`, `idle_timeout`).
  Sessions live in memory: a restart logs everyone out.
- Every form carries a per-session CSRF token; cross-site requests (`Origin` or
  `Sec-Fetch-Site`) are refused as well.
- `Content-Security-Policy: default-src 'none'; style-src 'self'; form-action 'self';
  frame-ancestors 'none'`. No JavaScript at all. All output goes through
  `html/template` escaping.
- Every page view and action is written to the audit log first; if that fails,
  nothing is shown or done. Login failures are audited and rate-limited per peer.
- Subjects are shown as `kind:hash-prefix`. Explain takes the raw value in a POST
  body, so it never lands in URLs, access logs or browser history.

The admin listener binds to loopback by default. With the compose example, reach it
by publishing it to the host's loopback only:

```yaml
# compose override, never on a public interface
services:
  abgard:
    ports: ["127.0.0.1:8082:8082"]
```

and in config `"listen": {"admin": "0.0.0.0:8082", "allow_public_admin": true}` (inside
the container network). Browsers accept `Secure` cookies on `http://localhost`; for any
other plain-HTTP host set `dashboard.insecure_cookie: true` only if you accept the risk,
or put TLS in front. Disable the UI with `dashboard.disabled: true`.

## Incidents

Decisions are grouped into incidents. A new decision joins the most recently active
open incident that shares a subject with it (any subject of its evidence events), or,
with `incidents.group_by_kind` (default on), that has the same source and event kind.
An incident closes after `quiet_period` (default 30 min) without new decisions.

Group-by-kind exists for IP rotation with fresh fabricated wallets: no subject repeats,
but it is one attack. Turn it off if one source reports many unrelated abusers at once.

## Alerts

`notifiers.webhook` posts to a Slack-compatible incoming webhook (`format: slack`,
`{"text": ...}`) or any endpoint taking JSON (`format: json`). The URL is a secret
(Slack webhook URLs embed a token), must be `https`, and redirects are never followed.

Alerts: `incident.opened`, `incident.escalated` (reached block), `incident.closed`,
`dependency.down` / `dependency.up` (Postgres or Redis unreachable or back; checked
every 10 s). Alerts carry counts, kinds and the source name, never subject values.

Alert flooding is bounded: a 256-entry queue that drops when full, `max_per_minute`
(default 10), a 30 min dedupe per incident and transition, and 3 delivery attempts.
Drops are counted in `abgard_notifications_total{outcome=...}`.

## Replay

```bash
abgard replay --dry-run -config candidate.json recorded.ndjson
```

Re-scores recorded ingest requests with the sources, event kinds, detectors and
policy in `candidate.json`, in memory, with a clock that follows `received_at`.
Nothing touches Postgres, Redis, enforcers or notifiers, and no secrets are needed.
Each line: `{"source": "shop", "received_at": "RFC 3339", "body": {"events": [...]}}`.
Output: decisions by action, per-subject strongest action and rules, incidents.
`-redact` shows hash prefixes instead of values; `-json` for machine-readable output.
