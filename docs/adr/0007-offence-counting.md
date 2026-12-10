# ADR 0007: Repeat offences count only expired, unrevoked decisions of the same action

Status: accepted, 2026-12-10 (P1)

## Context
The first implementation counted any earlier throttle or block, so the throttle that
precedes a block in one burst doubled the very first block. A test caught it.

## Decision
The offence number for a new decision with action A is 1 + the count of earlier
decisions for the subject with action A, created within `offence_window`, that have
expired and were not revoked. Revoked decisions are treated as false positives.

## Consequences
Escalation reflects returning after a countermeasure ran its course, not the ladder
steps of one burst.
