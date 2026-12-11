<?php

declare(strict_types=1);

namespace Abgard\Laravel\Tests;

use Abgard\Laravel\Client;
use Abgard\Laravel\Jobs\SendReport;
use Abgard\Laravel\RetryableReportException;
use Abgard\Laravel\Signer;
use Illuminate\Http\Client\ConnectionException;
use Illuminate\Http\Client\Request;
use Illuminate\Support\Facades\Bus;
use Illuminate\Support\Facades\Http;

final class QueuedReportTest extends TestCase
{
    public function test_report_is_queued_when_configured(): void
    {
        $this->app['config']->set('abgard.report_queue', 'default');
        $this->app['config']->set('abgard.report_queue_connection', 'redis');
        Bus::fake();
        Http::fake();

        abgard_report('claim.rejected', ['ip' => '203.0.113.7', 'wallet' => '0x2222'], ['tx_hash' => '0xdeadbeef'], 'quote:1');

        Http::assertNothingSent();
        Bus::assertDispatched(SendReport::class, function (SendReport $job) {
            return $job->queue === 'default' && $job->connection === 'redis'
                && $job->kind === 'claim.rejected'
                && $job->subjects === ['ip' => '203.0.113.7', 'wallet' => '0x2222']
                && preg_match('/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/', (string) $job->occurredAt) === 1;
        });
    }

    public function test_job_signs_when_it_runs_and_sends_occurred_at(): void
    {
        Http::fake(['abgard.test:8081/v1/events' => Http::response(['accepted' => 1], 202)]);
        $job = new SendReport('claim.rejected', ['ip' => '203.0.113.7'], [], null, '2026-12-09T03:00:00Z');

        $job->handle($this->app->make(Client::class));

        Http::assertSent(function (Request $r) {
            $ts = (int) $r->header('AG-Timestamp')[0];
            $sig = Signer::sign(self::SECRET, 'POST', '/v1/events', $ts, $r->header('AG-Nonce')[0], $r->body());

            return abs($ts - time()) < 5 // signed now, not when queued
                && hash_equals($sig, $r->header('AG-Signature')[0])
                && json_decode($r->body(), true)['events'][0]['occurred_at'] === '2026-12-09T03:00:00Z';
        });
    }

    /** @return iterable<string, array{0: callable}> */
    public static function retryable(): iterable
    {
        yield 'connection refused' => [fn () => throw new ConnectionException('down')];
        yield '503' => [fn () => Http::response(['error' => 'temporarily unavailable'], 503)];
        yield '429' => [fn () => Http::response(['error' => 'rate limited'], 429)];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('retryable')]
    public function test_transient_failures_make_the_job_retry(callable $response): void
    {
        Http::fake(['abgard.test:8081/*' => $response]);
        $job = new SendReport('claim.rejected', ['ip' => '203.0.113.7']);
        $this->assertSame(3, $job->tries);

        $this->expectException(RetryableReportException::class);
        $job->handle($this->app->make(Client::class));
    }

    public function test_permanent_refusal_is_not_retried(): void
    {
        Http::fake(['abgard.test:8081/*' => Http::response(['error' => 'unknown event kind'], 400)]);
        $job = new SendReport('not.configured', ['ip' => '203.0.113.7']);

        $job->handle($this->app->make(Client::class)); // no exception: nothing to retry
        Http::assertSentCount(1);
    }

    public function test_plain_report_never_throws(): void
    {
        Http::fake(['abgard.test:8081/*' => fn () => throw new ConnectionException('down')]);
        $this->assertFalse($this->app->make(Client::class)->report('claim.rejected', ['ip' => '203.0.113.7']));
    }
}
