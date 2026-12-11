# Background: abuse patterns abgard is built for

abgard was built after a crypto presale was hit by scripted fake payment
confirmations: quotes with fabricated wallets, confirmed with well-formed transaction
hashes that never existed on-chain, each reserving scarce allocation before
verification. The pattern is general, so this page describes it in standard terms.
The [attack-replay demo](../demo/presale-attack/) reproduces it.

Facts below are summaries of public sources (listed at the end); re-verify before
relying on them.

## The general pattern

| Standard | Category | How it applies |
|---|---|---|
| OWASP API Security Top 10 (2023) | **API6: Unrestricted Access to Sensitive Business Flows** | A legitimate flow (quote, then confirm) automated with fake inputs: a business-logic gap, not a crypto bug |
| OWASP Automated Threats (OAT) | **OAT-021 Denial of Inventory** | Each fake confirm reserved allocation without paying |
| OWASP Automated Threats (OAT) | **OAT-014 Vulnerability Scanning / OAT-004 Fingerprinting** | Hand-crafted values (`0xdeadbeef…`, burn addresses, amounts just under the price) probing the verifier's edges |

**State was committed on an unverified client claim.** A transaction hash is a claim
("I paid"), not evidence. Any system that moves scarce state (inventory, credit,
allocation, quota, rewards) before verifying the claim has this hole, crypto or not:
"I uploaded the file", "my payment is pending", "here is my referral".

## Abuse classes to design for

| Class | Example | Primary signal | First control |
|---|---|---|---|
| Inventory or allocation hold (OAT-021) | Fake reservations, fake confirms | Reservations never completed | Reserve only on evidence; expire holds; cap per subject |
| Scalping or sniping (OAT-005/013) | Bots buy limited stock at drop time | Velocity at a release moment | Queue or lottery, per-identity caps, bot check |
| Credential stuffing (OAT-008/007) | Admin login | Failed logins per account and IP | Per-account limiter, 2FA |
| Account creation (OAT-019) | Bonus or referral farming | Many accounts per device or IP | Proof of cost, referral holds |
| Cost inflation (API4) | Public endpoint triggers paid API calls | Spend per IP | Cache, budget per subject |
| Skewing (OAT-016) | Poisoned analytics endpoint | Volume per IP, impossible sequences | Rate limit, server-side sanity checks |
| Spamming (OAT-017) | Contact or error-report endpoints flooded | Volume, repetition | Rate limit, size caps, dedupe |
| Alert flooding | Attacker triggers chat alerts | Alert rate | Dedupe keys, rate-limited alerting |
| Object enumeration (API1) | `GET /purchase/{id}` for other people's ids | Sequential id probing | Unguessable ids, ownership checks |
| Log injection | Control characters in logged fields | Malformed input | Validate and encode before logging |

## What a crypto payment verifier must reject

abgard does not verify payments; the application does. These are the checks that
belong in the application, several of them documented exchange incidents ("fake
deposit" or "false top-up" attacks):

1. **Phantom hash:** a well-formed hash that never existed. Reserve nothing until the
   transaction is visible; expire otherwise.
2. **Failed transaction counted as paid:** require a successful receipt, not presence.
3. **Mempool replacement:** credit only on a final receipt.
4. **Reorgs:** use the chain's finality signal.
5. **Fake token with the same symbol:** pin the token contract per chain; never match
   on symbol or name.
6. **Non-standard tokens:** check status, the event from the pinned contract and the
   amount; prefer a balance delta.
7. **Sender spoofing:** bind the sender (native `from`, ERC-20 `topics[1]`, SOL signer).
8. **Replay or double credit:** unique index on (chain, tx hash); verify on the quoted
   chain.
9. **Tolerance gaming:** paying just under the price; alert on band-edge clusters.
10. **Stale quotes:** short quote TTL, price-feed freshness checks.
11. **Address poisoning:** lookalike addresses in transaction history; compare full
    addresses and publish addresses only through verified channels.
12. **RPC trust:** cross-check high-value credits with a second provider.

## Reuse before you build

| Tool | What it gives you | Gap for this problem |
|---|---|---|
| Cloudflare WAF and Lists | Edge blocking before your origin | Does not know what your app considers fraud |
| Cloudflare Turnstile | Bot check with single-use tokens | Needs a client widget |
| CrowdSec | Detection engine plus bouncers | Must be fed app-level events; rules are log patterns |
| fail2ban | Log-regex banning on one host | Single host, IP only |

The part worth building is the semantic layer: turning application facts ("this hash
was never seen on-chain") into scored events and expiring decisions, then reusing
existing enforcement points. That is abgard.

## Design principles

1. **Never commit scarce state on an unverified claim.** Reserve on evidence, release on
   expiry.
2. **Make an attack cost you nothing before trying to block the attacker.** Blocking is
   noise reduction; IPs rotate and wallets are free.
3. **Identities are cheap and attacker-controlled.** Score weak signals with decay and
   TTLs. Never block on an unauthenticated body field: an attacker could put a
   victim's wallet in fake requests (**block poisoning**).
4. **Trust only real client IPs from configured proxies.**
5. **Allowlist proven-good before you denylist.**
6. **Every automatic decision is logged, explainable, reversible and expiring.**
7. **Dry-run before enforcing**, and keep a kill switch.
8. **Fail open for availability, fail closed for value movement.**
9. **Don't publish tuned thresholds.** Open-source the mechanism, keep the configuration
   private.

## Sources

- OWASP API Security Project: https://owasp.org/projects/api-security-project
- OWASP Automated Threats to Web Applications: https://owasp.org/projects/automated-threats-to-web-applications
- OWASP Bot Management cheat sheet: https://cheatsheetseries.owasp.org/cheatsheets/Bot_Management_and_Anti-Automation_Cheat_Sheet
- SlowMist, false top-up attacks: https://slowmist.medium.com/how-does-the-false-top-up-attack-break-through-the-defense-of-the-exchange-d6e8ebb434f5
- DEPOSafe (fake deposits in Ethereum contracts): https://ar5iv.labs.arxiv.org/html/2006.06419
- Scam tokens and contract identity: https://ethereum.org/en/guides/how-to-id-scam-tokens
- Address poisoning: https://arxiv.org/html/2501.16681v3
- Cloudflare Lists: https://developers.cloudflare.com/waf/tools/lists
- Cloudflare Turnstile server-side validation: https://developers.cloudflare.com/turnstile/get-started/server-side-validation/
- CrowdSec bouncers: https://docs.crowdsec.net/u/bouncers/nginx
