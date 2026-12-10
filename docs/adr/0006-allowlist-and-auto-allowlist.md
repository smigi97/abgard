# ADR 0006: Allowlist wins over automatic decisions; only accounts are auto-allowlisted

Status: accepted, 2026-12-10 (P1)

## Decision
- An active allowlist entry caps automatic decisions for that subject at `watch`.
- On `/v1/check`, if any queried subject is allowlisted the answer is `allow`, so a
  verified buyer on a blocked shared IP still gets through when the app passes the account.
- Event kinds may set `allowlist_ttl`; their **proven** subjects of kinds in
  `auto_allowlist_kinds` (default: `account`) are allowlisted for that long.
  IPs are never auto-allowlisted: one cheap real purchase must not launder an IP.

## Consequences
An attacker with one verified account can use it from a blocked IP. The account is still
scored and watched, and the allowlist entry expires. Admin-created blocks that override
the allowlist are not in scope yet.
