# Security policy

abgard sits on the request path of other applications, so security reports get
priority over everything else.

## Reporting a vulnerability

Please **do not open a public issue.** Use GitHub's private reporting:
**Security → Report a vulnerability** on https://github.com/smigi97/abgard.

Include what you found, how to reproduce it, the version or commit, and the impact
you expect. You will get an acknowledgement within 3 working days and an assessment
within 10. Fixes for confirmed issues are released as soon as they are ready, with a
GitHub Security Advisory crediting you unless you prefer otherwise.

Good-faith research that respects users' privacy, does not degrade others' services
and stays within this repository and your own deployments is welcome; it will not be
pursued.

## Supported versions

Before 1.0, only the latest release gets security fixes.

## What counts as a vulnerability

Anything that breaks a guarantee in [docs/threat-model.md](docs/threat-model.md), for
example:

- an unauthenticated or wrongly scoped caller changing decisions, the allowlist or the
  kill switch;
- a value from a request body (a "claimed" subject) leading to a throttle or block;
- a spoofed `X-Forwarded-For` or `X-Abgard-Client-IP` attributing traffic to another IP;
- bypassing signature, timestamp or replay checks on ingest;
- abgard failing **closed** (blocking traffic) because a dependency is down;
- secrets, raw IPs or other identifiers in logs, alerts, the API or the dashboard
  where the docs say they are not;
- injection into the nginx deny file, the Cloudflare list, SQL, logs or HTML;
- an unaudited admin action.

Not in scope: volumetric DDoS against your deployment, findings that need root on the
host, and deployments that expose Postgres, Redis or the admin listener to the
internet against the documentation.

## Hardening checklist for operators

- Keep the admin listener on loopback; never publish it publicly.
- Put secrets in files or environment variables with tight permissions; 32+ random
  bytes each.
- Configure `trusted_proxies` to exactly your nginx or load balancer addresses.
- Start with `enforcement.enabled: false`, review decisions, then enable.
- Tune thresholds privately; the shipped numbers are examples.
- Alert on `abgard_fail_open_total`, `abgard_auth_misconfigured_total` and `up`.
