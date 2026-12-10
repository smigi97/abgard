<?php

declare(strict_types=1);

namespace Abgard\Laravel\Middleware;

use Abgard\Laravel\Client;
use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

/**
 * Asks abgard before the request reaches the app.
 *
 * - block: 403, throttle: 429 with Retry-After; JSON ({"message": ...}) when the
 *   request expects JSON, plain text otherwise (messages in config abgard.messages)
 * - challenge: continues, with $request->attributes 'abgard.challenge' = true
 *   so the app can show its own challenge (e.g. Turnstile)
 * - dry-run: continues, with 'abgard.would' set to what would have happened
 * - abgard unreachable, slow or broken: continues (fail open)
 *
 * The client IP is $request->ip(), so configure Laravel's TrustProxies for
 * your proxies; otherwise every request has the proxy's IP.
 */
class AbgardCheck
{
    public function __construct(private readonly Client $client)
    {
    }

    public function handle(Request $request, Closure $next): Response
    {
        $subjects = ['ip' => (string) $request->ip()];
        if (config('abgard.check_account', true) && ($user = $request->user()) !== null) {
            $subjects['account'] = (string) $user->getAuthIdentifier();
        }
        $decision = $this->client->check($subjects);
        $request->attributes->set('abgard.decision', $decision);

        if ($decision->blocks()) {
            return $this->deny($request, 403, (string) config('abgard.messages.block', 'Access denied.'), []);
        }
        if ($decision->throttles()) {
            return $this->deny($request, 429, (string) config('abgard.messages.throttle', 'Too many attempts. Please wait a moment and try again.'), [
                'Retry-After' => (string) $decision->retryAfter(),
            ]);
        }
        if ($decision->challenges()) {
            $request->attributes->set('abgard.challenge', true);
        }
        if ($decision->would !== null) {
            $request->attributes->set('abgard.would', $decision->would);
        }

        return $next($request);
    }

    /** @param array<string, string> $headers */
    private function deny(Request $request, int $status, string $message, array $headers): Response
    {
        $headers['Cache-Control'] = 'no-store';
        if ($request->expectsJson()) {
            return response()->json(['message' => $message], $status, $headers);
        }

        return response($message, $status, $headers);
    }
}
