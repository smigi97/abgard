# Cloudflare Lists enforcer

Pushes abgard's active, enforced IP blocks to a Cloudflare custom IP list, so blocked
clients are stopped at the edge before they reach your server. A WAF custom rule
refers to the list.

The enforcer **reconciles**: on every sync it makes the edge list equal to the
desired set (add what is missing, remove what is not active any more). It never sends
deltas, so a lost update, a manual edit or an abgard restart cannot leave stale
blocks behind.

## Setup

1. **Create a dedicated list.** Cloudflare dashboard → Manage Account → Configurations
   → Lists → Create list, type **IP**, name e.g. `abgard_blocked`. Use it only for
   abgard: the enforcer replaces the whole list, and it **refuses to run** if the list
   holds items it did not create (comment prefix `abgard`) unless `take_ownership` is
   set.
2. **Create an API token** (My Profile → API Tokens → Create custom token):
   - Permissions: **Account → Account Filter Lists → Edit**. Nothing else.
   - Account resources: only the account that owns the list.
   - Optional: restrict client IP to your server's address, and set an expiry.

   Not verified: whether "Get list" (used once per sync to check the list is an IP
   list) accepts an Edit-only token. The item endpoints document Edit as sufficient.
   If the first sync fails with an authorization error on the list itself, add
   **Account Filter Lists → Read**.
3. **Create the WAF rule** on each zone (Security → WAF → Custom rules):
   expression `(ip.src in $abgard_blocked)`, action **Block**.
4. **Configure abgard** (token from a file or environment variable, never inline):

```json
"enforcers": {
  "cloudflare": {
    "enabled": true,
    "enforce": false,
    "account_id": "0123456789abcdef0123456789abcdef",
    "list_id": "fedcba9876543210fedcba9876543210",
    "token": { "file": "/run/secrets/abgard_cloudflare_token" },
    "interval": "60s",
    "verify_every": "5m",
    "max_items": 9000
  }
}
```

5. Run with `"enforce": false` first. Each sync computes the diff and logs nothing to
   Cloudflare. Switch to `true` when the dry-run looks right.

## Behaviour

| Situation | What happens |
|---|---|
| Nothing changed | No API call until `verify_every` passes; then the list is read to catch drift |
| Decisions changed | One `PUT …/items` with the full set, then the async operation is polled until `completed` |
| Kill switch on | The list is emptied |
| Item abgard did not create | Sync refused, error logged, alert after 3 failures |
| 429 or Cloudflare down | Error logged; the edge keeps its last state; retried next interval; alert after 3 failures in a row, and on recovery |
| More blocks than `max_items` | The newest blocks are pushed; keep `max_items` under your plan's limit |
| IPv6 | Pushed as the /64 abgard scores on; prefixes wider than /48 (v6) or /24 (v4) are never pushed |

Plan limits (Cloudflare docs, 2026-12-10): Free 1 list, 10,000 items across lists;
Pro and Business 10 lists, 10,000 items; Enterprise 1,000 lists, 500,000 items.
API: 1,000,000 item modifications and 30,000 modifying requests per 12 h; 1,200
requests per 5 minutes per user. With the defaults (sync every 60 s, a read at most
every 5 min while idle) abgard stays far below these.

Security: requests go only to `api_base` (default `https://api.cloudflare.com/client/v4`,
https enforced), redirects are not followed, responses are size-limited, and errors
never include the token, account id or list id.

## Not verified

The enforcer was tested against a local mock of the Lists API (async operations,
cursor pagination, 429, failed and stuck operations), not against a real Cloudflare
account. The documented conflict about a second bulk operation while one is pending
(queued or rejected) is handled by waiting for each operation and retrying on 429.
