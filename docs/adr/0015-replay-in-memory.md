# ADR 0015: Replay runs the real engine in memory

Status: accepted, 2026-12-10 (P3)

## Decision
`abgard replay --dry-run` builds the same engine as `serve` from a candidate config,
but with the in-memory store and cache, a fake clock that follows each line's
`received_at`, throwaway secrets, and enforcers, notifiers and dashboard switched off.
It refuses to run without `--dry-run`.

## Consequences
Replay results match production scoring exactly, because it is the same code. Input
is recorded ingest bodies (raw values), not database exports (which hold only hashes);
the P5 attack-replay demo will use this format.
