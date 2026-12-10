# ADR 0009: The auth_request endpoint answers 503 to untrusted callers

Status: accepted, 2026-12-10 (P2)

## Context
`GET /v1/auth` trusts the client IP that nginx puts in `X-Abgard-Client-IP`, so it
must only accept that header from nginx (trusted proxy address plus a check token).
nginx passes 401 and 403 from the subrequest to the client.

## Decision
An untrusted or unauthenticated caller gets **503** with no body, plus a metric
(`abgard_auth_misconfigured_total`) and an error log line. nginx turns 503 into allow.

## Consequences
A typo in the token or the nginx address cannot take the site down; it shows up as an
alert instead. An attacker who reaches the endpoint directly learns nothing and changes
nothing. The trade-off: during a misconfiguration nothing is enforced at nginx.
