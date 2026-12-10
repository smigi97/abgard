# Attack-replay demo: the presale fake-confirm incident

On 2026-12-08/09 a crypto presale was hit by scripted fake payment confirmations:
quotes with fabricated wallets, confirmed with well-formed transaction hashes that never
existed on-chain. Each fake confirm reserved scarce allocation before verification. The
app fixed the root cause itself (reserve nothing until a payment is verified). This
demo shows what abgard adds on top, and, just as important, what it does not catch.

`gen/` writes a deterministic recording (337 events, documentation IP ranges only) of
the patterns seen, mixed with honest buyers. The app is assumed to report a
`claim.rejected` event when its verifier finds no such transaction, `payment.verified`
for real payments, and `payment.band_edge` for amounts just under the quote.

```bash
go run ./demo/presale-attack/gen > events.ndjson
go run ./cmd/abgard replay --dry-run -config demo/presale-attack/config.json events.ndjson
```

Replay runs the real engine in memory; nothing else is needed. `config.json` holds
**example** thresholds, not tuned ones.

## What happens

| Phase | Pattern | Outcome |
|---|---|---|
| Honest buyers | 20 buyers, one verified payment each; two mistype a hash once | No action. Their accounts are allowlisted by the verified payment. |
| A, 22:30 | One IP, 30 confirms in 10 min, wallets ending in `dead`, `0xdeadbeef…` hashes, $100,000 amounts | **IP blocked** (fabricated values plus repeated rejections), escalating within minutes |
| B, 23:00 | Rotation over 60 IPv4 addresses, one confirm each, wallet `0x2222…`, `0xdeadbeef…` hashes, $99.92 | Each IP only **watched**: one rejection per address is not enough to block anyone. The shared wallet is watched (claimed, never blocked). All of it lands in the same incident. |
| C, 23:20 | 12 confirms from different IPv6 addresses in one /64 | **The /64 is blocked**: abgard scores IPv6 per /64, so rotating inside it does not help |
| D, 23:40 | A logged-in account rotating IPs | **Account blocked** regardless of the IP |
| E, 00:00 | Block poisoning: 200 confirms from rotating IPs using an honest buyer's wallet | The buyer's wallet is only **watched**; the buyer's account and IP get nothing |
| F, 00:15 | Five accounts paying $99.92 for $100 | No action (too weak alone; visible in explain) |

Excerpt of the output:

```
Replayed 337 lines, 337 events accepted. Decisions: map[block:3 throttle:3 watch:66]
STRONGEST  SUBJECT                                            PROVENANCE  DECISIONS  RULES
block      ip:203.0.113.66                                    proven      3          fabricated-values,rejected-claims
block      ip:2001:db8:66:1::/64                              proven      3          claim-velocity,rejected-claims
block      account:acct-9001                                  proven      3          claim-velocity,rejected-claims
watch      ip:198.51.100.1                                    proven      1          fabricated-values,rejected-claims
watch      wallet:0x2222222222222222222222222222222222222222  claimed     2          rejected-claims
…          (58 more rotating IPs, each watch)
watch      wallet:0xb79c155b…                                 claimed     1          rejected-claims   <- the victim
incident: claim.rejected from presale: 72 decisions, 78 subjects, strongest block
```

`gen/demo_test.go` asserts these outcomes, so the demo cannot drift from this page.

## Lessons

- **Blocking is noise reduction.** Phase B shows a patient attacker rotating IPv4
  addresses stays below any per-IP threshold that would not also hit honest users who
  make one mistake. The root-cause fix in the app is what stops the damage; abgard
  makes the attack visible (one incident, 60 watched IPs, one alert) and expensive.
- **Prove identity where you can.** Accounts (phase D) and IPv6 /64s (phase C) are
  much harder to rotate than IPv4 addresses.
- **Never block on what the attacker typed.** Phase E would have blocked an honest buyer
  in a naive system. Wallets from request bodies are claimed and capped at watch.
- **Tune with replay, privately.** Change `config.json`, replay, compare. Do not publish
  the numbers you use in production.
