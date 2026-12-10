# ADR 0004: Metrics, UUIDv7 and migrations without dependencies

Status: accepted, 2026-12-10 (P1)

## Decision
- Prometheus metrics: a ~150-line counter registry writing the text exposition format
  (`internal/metrics`), instead of `prometheus/client_golang`.
- IDs: UUIDv7 generated with `crypto/rand` (`internal/id`).
- Migrations: SQL files embedded with `//go:embed`, applied in order under a Postgres
  advisory lock, one transaction per file, recorded in `schema_migrations`.

## Consequences
Only two direct dependencies (pgx, go-redis). Histograms are not available yet; latency
budgets will be measured with a load test in P2 rather than with histogram metrics.
