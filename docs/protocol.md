# abgard wire protocol

abgard is language-neutral. Any app integrates with two HTTP calls: report facts
with a signed `POST /v1/events`, and ask with `GET /v1/check`. nginx can ask by
itself with `GET /v1/auth` (see `nginx.md`). SDKs, such as `sdk/laravel`, are thin
wrappers around this document.

## 1. Reporting: `POST /v1/events`

```json
{
  "events": [
    {
      "kind": "claim.rejected",
      "subjects": { "ip": "203.0.113.7", "account": "42", "wallet": "0x2222…" },
      "fields": { "tx_hash": "0xdeadbeef", "amount": "99.92" },
      "evidence_ref": "quote:1234",
      "occurred_at": "2026-12-09T03:00:00Z"
    }
  ]
}
```

- `kind` must be declared in the server's `event_kinds`.
- `subjects` are identifiers. The server treats a subject as **proven** only if your
  source's `attests` config lists its kind (typically `ip` and `account`, which your
  app resolves itself). Everything else is **claimed**: it is scored, but it can
  never be throttled or blocked. So report values from request bodies freely.
- `fields` are evidence values used by pattern detectors and shown by `explain`.
  Do not put personal data in fields: send identifiers as subjects, which are stored
  only as keyed hashes.
- Limits (defaults): body 64 KiB, 50 events per request, 8 subjects and 16 fields per
  event, field values up to 256 bytes, JSON nesting depth 8. Control characters are
  rejected.

Answers: `202 {"accepted": n}`, `400` invalid payload (with a reason), `401` bad
signature, `413` too large, `429` source over its rate, `503` temporarily
unavailable (retry later; abgard refuses ingest when it cannot guarantee replay
protection).

### Signing

Headers:

| Header | Value |
|---|---|
| `AG-Key-Id` | the source's key id |
| `AG-Timestamp` | Unix seconds; must be within ±60 s of the server clock |
| `AG-Nonce` | 16–128 characters `[A-Za-z0-9_-]`, unique per request |
| `AG-Signature` | lower-case hex HMAC-SHA256, see below |

```
message   = METHOD + "\n" + REQUEST_URI + "\n" + TIMESTAMP + "\n" + NONCE + "\n" + hex(sha256(body))
signature = hex(HMAC-SHA256(secret, message))
```

`REQUEST_URI` is the path (and query, if any) as the server receives it, e.g.
`/v1/events`. Sign the exact bytes you send.

**Test vector** (all implementations must produce this):

| Input | Value |
|---|---|
| secret | `test-secret-0123456789abcdef0123456789` |
| method | `POST` |
| request URI | `/v1/events` |
| timestamp | `1765400000` |
| nonce | `n0nce-0123456789abcd` |
| body | `{"events":[{"kind":"claim.rejected","subjects":{"ip":"203.0.113.7"}}]}` |
| **signature** | `a10de52e97a926d87462f9f06a46d282b10b270642f5b12b88a87d72d19e7c48` |

It is checked by `internal/auth/vector_test.go` (Go), `sdk/laravel/tests/SignerTest.php`
(PHP) and was cross-checked with Python's standard library.

**Go**
```go
sum := sha256.Sum256(body)
m := hmac.New(sha256.New, secret)
m.Write([]byte(method + "\n" + uri + "\n" + strconv.FormatInt(ts, 10) + "\n" + nonce + "\n" + hex.EncodeToString(sum[:])))
sig := hex.EncodeToString(m.Sum(nil))
```

**Python**
```python
msg = f"{method}\n{uri}\n{ts}\n{nonce}\n{hashlib.sha256(body).hexdigest()}"
sig = hmac.new(secret, msg.encode(), hashlib.sha256).hexdigest()
```

**Node.js**
```js
const bodyHash = crypto.createHash('sha256').update(body).digest('hex');
const sig = crypto.createHmac('sha256', secret)
  .update(`${method}\n${uri}\n${ts}\n${nonce}\n${bodyHash}`).digest('hex');
```

**PHP**
```php
$sig = hash_hmac('sha256', "$method\n$uri\n$ts\n$nonce\n".hash('sha256', $body), $secret);
```

## 2. Checking: `GET /v1/check`

```
GET /v1/check?ip=203.0.113.7&account=42
Authorization: Bearer <token with the "check" scope>
```

1 to 4 subjects as `kind=value`. Answer (`200`):

```json
{"action": "block", "until": "2026-12-10T17:41:25Z"}
{"action": "allow", "dry_run": true, "would": "throttle", "until": "…"}
{"action": "allow"}
```

`action` is one of `allow`, `throttle`, `challenge`, `block`. The answer never
includes reasons, scores or evidence. Clients **must fail open**: on a timeout,
connection error, non-200 status or unexpected body, allow the request. Use short
timeouts (the Laravel SDK uses 50 ms to connect and 150 ms in total) and a micro-cache
of 1–5 s; never cache errors.

If any subject is allowlisted, the answer is `allow`.

## 3. nginx: `GET /v1/auth`

For `auth_request`. nginx sends the client IP in `X-Abgard-Client-IP` (from its own
`$remote_addr`) and a check-scoped bearer token. Answers: `204` allow, `403` deny with
`X-Abgard-Action: block|throttle`, `204` with `X-Abgard-Action: challenge` or
`X-Abgard-Would: <action>` in dry-run. A caller that is not in `trusted_proxies` or
lacks the token gets `503`, which the documented nginx config turns into allow.
