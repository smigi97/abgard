# ADR 0013: Incidents group decisions by shared subject or by source and kind

Status: accepted, 2026-12-10 (P3)

## Context
Grouping every event would turn normal traffic into incidents. Grouping only by shared
subject misses IP rotation where every request uses a fresh fabricated wallet.

## Decision
- Only decisions (watch or stronger) feed incidents.
- A decision joins the most recently active open incident that shares any subject of
  its evidence events, or (default on, `group_by_kind`) has the same source and event kind.
- Closed after a quiet period without new decisions; alerts on open, on reaching
  block, and on close.
- Grouping failures never fail ingest: the decision is already stored.
- One process serializes grouping with a mutex; the Postgres row lock keeps counters
  right across instances, but two instances may open twin incidents for one burst.

## Consequences
One attack is one incident and one alert, not hundreds. Unrelated abusers reported by
one source at the same time may share an incident while `group_by_kind` is on.
