<?php

declare(strict_types=1);

namespace Abgard\Laravel\Tests;

use Abgard\Laravel\Client;
use Abgard\Laravel\Facades\Abgard;
use Abgard\Laravel\Signer;
use Illuminate\Http\Client\Request;
use Illuminate\Support\Facades\Http;

final class ReportTest extends TestCase
{
    public function test_report_is_signed_like_the_server_expects(): void
    {
        Http::fake(['abgard.test:8081/v1/events' => Http::response(['accepted' => 1], 202)]);
        abgard_report('claim.rejected', ['ip' => '203.0.113.7', 'wallet' => '0x2222'], ['tx_hash' => '0xdeadbeef'], 'quote:42');

        Http::assertSent(function (Request $r) {
            $body = $r->body();
            $expected = Signer::sign(
                self::SECRET,
                'POST',
                '/v1/events',
                (int) $r->header('AG-Timestamp')[0],
                $r->header('AG-Nonce')[0],
                $body,
            );
            $json = json_decode($body, true);

            return $r->method() === 'POST'
                && $r->header('AG-Key-Id')[0] === 'shop-1'
                && hash_equals($expected, $r->header('AG-Signature')[0])
                && abs((int) $r->header('AG-Timestamp')[0] - time()) < 5
                && $json['events'][0]['kind'] === 'claim.rejected'
                && $json['events'][0]['subjects'] === ['ip' => '203.0.113.7', 'wallet' => '0x2222']
                && $json['events'][0]['evidence_ref'] === 'quote:42'
                && ! str_contains($body, self::SECRET);
        });
    }

    public function test_report_failure_never_throws(): void
    {
        Http::fake(['abgard.test:8081/*' => Http::response(['error' => 'temporarily unavailable'], 503)]);
        $this->assertFalse($this->app->make(Client::class)->report('claim.rejected', ['ip' => '203.0.113.7']));
        Abgard::report('claim.rejected', ['ip' => '203.0.113.7']); // facade, no exception
        $this->assertTrue(true);
    }

    public function test_report_after_response_defers_until_terminating(): void
    {
        $this->app['config']->set('abgard.report_after_response', true);
        Http::fake(['abgard.test:8081/*' => Http::response(['accepted' => 1], 202)]);
        // Tests run in the console, where reporting is immediate by design;
        // force the web-request behaviour.
        $reporter = new class($this->app, $this->app->make(Client::class)) extends \Abgard\Laravel\Reporter {
            protected function shouldDefer(): bool
            {
                return true;
            }
        };
        $reporter->report('claim.rejected', ['ip' => '203.0.113.7']);
        Http::assertNothingSent();
        $this->app->terminate();
        Http::assertSentCount(1);
    }

    public function test_disabled_client_sends_nothing(): void
    {
        $this->app['config']->set('abgard.enabled', false);
        $this->app->forgetInstance(Client::class);
        $this->app->forgetInstance(\Abgard\Laravel\Reporter::class);
        Http::fake();
        abgard_report('claim.rejected', ['ip' => '203.0.113.7']);
        $this->get('/protected')->assertOk();
        Http::assertNothingSent();
    }
}
