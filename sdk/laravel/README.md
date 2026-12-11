# abgard for Laravel

A thin client for [abgard](https://github.com/smigi97/abgard): report abuse events and check
requests. Every failure fails open: if abgard is down or slow, your app behaves as
if it were not installed. Runtime requirements are Laravel's own packages
(12.x or 13.x) and PHP 8.2+; nothing else.

## Install

```bash
composer require smigi97/abgard-laravel
php artisan vendor:publish --tag=abgard-config
```

```dotenv
ABGARD_URL=http://abgard:8081          # private network only
ABGARD_KEY_ID=shop-1
ABGARD_SOURCE_SECRET=...               # 32+ bytes, from your secret store
ABGARD_CHECK_TOKEN=...                 # token with the "check" scope
```

## Report

```php
// After your verifier rejects a payment claim:
abgard_report('claim.rejected',
    ['ip' => $request->ip(), 'account' => (string) $user->id, 'wallet' => $wallet],
    ['tx_hash' => $txHash, 'amount' => (string) $amount],
    evidenceRef: "quote:{$quote->id}",
);

// or Abgard::report(...)
```

Reports are sent after the response (`report_after_response`), so users never wait.
To survive abgard restarts, send them through your queue instead:
`ABGARD_REPORT_QUEUE=default` (optionally `ABGARD_REPORT_QUEUE_CONNECTION`). The
`SendReport` job tries 3 times with backoff, signs when it runs, and drops a report that
abgard refuses for good (logged).
Put values from request bodies (wallets, emails) in subjects freely: abgard treats
them as claimed and never blocks them. Only kinds your source attests (usually `ip`
and `account`) can lead to throttles or blocks.

## Check

```php
Route::middleware('abgard')->post('/purchase/confirm', ConfirmController::class);
```

| abgard answer | Middleware |
|---|---|
| `block` | 403 (JSON `{"message": …}` for API requests; text in `abgard.messages`) |
| `throttle` | 429 with `Retry-After` (JSON for API requests) |
| `challenge` | continues; `$request->attributes->get('abgard.challenge') === true` |
| dry-run | continues; `abgard.would` holds what would have happened |
| error, timeout | continues (fail open) |

The IP comes from `$request->ip()`: configure `TrustProxies` for your load balancer
or Cloudflare, or every user shares the proxy's IP. Answers are cached for
`cache_ttl` seconds (default 2) under hashed keys; errors are never cached.

If nginx already runs the `auth_request` check, use the middleware only on routes
where you also want to check the account.

## Tests

```bash
composer install
vendor/bin/phpunit
```

The signer is checked against the shared test vector in [docs/protocol.md](https://github.com/smigi97/abgard/blob/main/docs/protocol.md).
