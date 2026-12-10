# ADR 0002: Provenance is part of every subject, and scores are kept per provenance

Status: accepted, 2026-12-10 (P1)

## Context
Block poisoning: an attacker puts a victim's wallet or email in requests to get the
victim blocked. Values from request bodies are attacker-controlled.

## Decision
- Each subject is `Proven` or `Claimed`. A source proves only the kinds listed in its
  `attests` config; everything else it sends is `Claimed`.
- `core.MaxActionFor(Claimed)` is `watch`. The engine caps the action, `Decision.Validate`
  rejects violations, and Postgres has `CHECK (provenance = 1 OR action <= 1)`.
- Scores are stored per subject **and** provenance (`ag:s:{kind}:{hash}:{proven|claimed}`),
  so claimed evidence never raises a proven score for the same value.
- The pattern detector attributes fabricated values to the event's proven subjects
  (the sender), not to the claimed values.

## Consequences
Three independent layers must all fail before a claimed subject is enforced. Tested by
`TestBlockPoisoningVictimWalletNeverBlocked`, `TestUnattestedSubjectCannotBeBlocked` and
the Postgres integration test `TestClaimedEnforcementRejectedByDatabase`. A mutation
check (removing the cap) makes the first two fail.
