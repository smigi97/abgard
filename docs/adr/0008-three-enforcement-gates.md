# ADR 0008: Enforcement needs three gates

Status: accepted, 2026-12-10 (P1)

## Decision
A check returns a non-allow action only if all hold:
1. the decision was created while `enforcement.enabled` was true (recorded as its mode);
2. the responder's own `enforce` flag is true (`responders.check.enforce`);
3. the global kill switch is off.

Otherwise the answer is `allow` with `"dry_run": true` and `"would": "<action>"`.

## Consequences
Turning enforcement on does not retroactively enforce decisions made in dry-run, which
avoids a mass block when switching modes. New evidence after the switch does create
enforcing decisions, even while an older dry-run decision is active: wherever one
decision per subject is chosen (engine, Redis, reconcile), an enforcing decision
outranks any dry-run one (`core.Outranks`; found in the final review). The kill switch is stored in Postgres and
polled every 2 s; if Postgres is down the last known value is kept. If both stores are
down, the emergency path is `responders.check.enforce: false` and a restart.
