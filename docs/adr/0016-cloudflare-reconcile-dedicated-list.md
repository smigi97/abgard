# ADR 0016: Cloudflare enforcer replaces a dedicated list with the full desired set

Status: accepted, 2026-12-10 (P4)

## Context
The brief requires the edge list to equal the active decisions. Cloudflare item writes
are asynchronous, rate-limited, and limited to one pending bulk operation per account.
Item deletes need Cloudflare item ids, not IPs.

## Decision
- Each sync reads the list (paginated), diffs it against the desired set, and if they
  differ sends one `PUT …/items` with the full desired set, then polls the operation.
- No delta bookkeeping: whatever happened in between (manual edits, lost writes,
  restarts), the next sync converges.
- The list must be dedicated: items without the `abgard` comment prefix stop the sync
  unless `take_ownership` is set, so a hand-curated allow or block list is never wiped.
- When nothing changed, the list is only re-read every `verify_every` (default 5 min).
- The same desired-set function feeds the deny file and Cloudflare, so the two
  fallbacks never disagree.

## Consequences
Each change rewrites up to `max_items` items, which counts against the 1,000,000
modifications per 12 h; at 9,000 items that allows about 110 changes per 12 h of a
full list. For larger lists, a delta mode (POST adds, DELETE by item id) would be
needed; it is not built.
