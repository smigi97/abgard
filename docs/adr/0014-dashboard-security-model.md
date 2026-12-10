# ADR 0014: Dashboard without JavaScript, in-memory sessions, audit before render

Status: accepted, 2026-12-10 (P3)

## Decision
- Server-rendered `html/template`, no JavaScript, CSP `default-src 'none'`.
- Login exchanges an admin token for a random 256-bit session id in an `HttpOnly`,
  `SameSite=Strict`, `Secure` cookie scoped to `/ui`; absolute and idle expiry.
- Every POST needs the session's CSRF token and must not be cross-site.
- Every page and action is audited before it renders or runs; no audit, no response.
- Sessions are kept in memory, not in Postgres.

## Consequences
No session table to protect or clean. A restart logs users out, and several abgard
instances behind one URL would need sticky sessions; the admin listener is meant to be
local, so this is acceptable for now.
