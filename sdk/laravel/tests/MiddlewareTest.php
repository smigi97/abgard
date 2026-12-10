<?php

declare(strict_types=1);

namespace Abgard\Laravel\Tests;

use Illuminate\Http\Client\ConnectionException;
use Illuminate\Http\Client\Request;
use Illuminate\Support\Facades\Http;

final class MiddlewareTest extends TestCase
{
    private function answer(array $json, int $status = 200): void
    {
        Http::fake(['abgard.test:8081/v1/check*' => Http::response($json, $status)]);
    }

    public function test_allow_passes(): void
    {
        $this->answer(['action' => 'allow']);
        $this->get('/protected')->assertOk()->assertJson(['ok' => true]);
        Http::assertSent(function (Request $r) {
            return str_contains($r->url(), '/v1/check')
                && $r->hasHeader('Authorization', 'Bearer check-token-for-tests-0123456789abcdef')
                && $r['ip'] === '127.0.0.1';
        });
    }

    public function test_block_is_403(): void
    {
        $this->answer(['action' => 'block', 'until' => gmdate('c', time() + 600)]);
        $this->get('/protected')->assertStatus(403);
    }

    public function test_throttle_is_429_with_retry_after(): void
    {
        $this->answer(['action' => 'throttle', 'until' => gmdate('c', time() + 90)]);
        $res = $this->get('/protected')->assertStatus(429);
        $retry = (int) $res->headers->get('Retry-After');
        $this->assertGreaterThanOrEqual(85, $retry);
        $this->assertLessThanOrEqual(90, $retry);
    }

    public function test_api_requests_get_json_errors(): void
    {
        $this->answer(['action' => 'block']);
        $this->getJson('/protected')->assertStatus(403)->assertExactJson(['message' => 'Access denied.']);
    }

    public function test_api_throttle_is_json_with_configured_message(): void
    {
        $this->app['config']->set('abgard.messages.throttle', 'Slow down.');
        $this->answer(['action' => 'throttle', 'until' => gmdate('c', time() + 30)]);
        $res = $this->getJson('/protected')->assertStatus(429)->assertExactJson(['message' => 'Slow down.']);
        $this->assertNotNull($res->headers->get('Retry-After'));
    }

    public function test_challenge_continues_with_attribute(): void
    {
        $this->answer(['action' => 'challenge']);
        $this->get('/protected')->assertOk()->assertJson(['challenge' => true]);
    }

    public function test_dry_run_continues_and_exposes_would(): void
    {
        $this->answer(['action' => 'allow', 'dry_run' => true, 'would' => 'block']);
        $this->get('/protected')->assertOk()->assertJson(['would' => 'block']);
    }

    /** @return iterable<string, array{0: callable}> */
    public static function failures(): iterable
    {
        yield 'connection refused' => [fn () => throw new ConnectionException('refused')];
        yield 'server error' => [fn () => Http::response('boom', 500)];
        yield 'unauthorized' => [fn () => Http::response(['error' => 'unauthorized'], 401)];
        yield 'garbage json' => [fn () => Http::response('not json', 200)];
        yield 'unknown action' => [fn () => Http::response(['action' => 'nuke'], 200)];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('failures')]
    public function test_fails_open(callable $response): void
    {
        Http::fake(['abgard.test:8081/*' => $response]);
        $this->get('/protected')->assertOk();
    }

    public function test_answers_are_micro_cached(): void
    {
        $this->answer(['action' => 'block']);
        $this->get('/protected')->assertStatus(403);
        $this->get('/protected')->assertStatus(403);
        Http::assertSentCount(1);
    }

    public function test_failures_are_not_cached(): void
    {
        Http::fakeSequence('abgard.test:8081/*')
            ->pushFailedConnection()
            ->push(['action' => 'block']);
        $this->get('/protected')->assertOk();          // failed open
        $this->get('/protected')->assertStatus(403);   // asked again, not cached
        Http::assertSentCount(2);
    }

    public function test_cache_keys_do_not_contain_identifiers(): void
    {
        $this->answer(['action' => 'allow']);
        $this->get('/protected');
        $store = $this->app['cache']->store('array')->getStore();
        $keys = array_keys((fn () => $this->storage)->call($store));
        $this->assertNotEmpty($keys);
        foreach ($keys as $k) {
            $this->assertStringNotContainsString('127.0.0.1', $k);
        }
    }
}
