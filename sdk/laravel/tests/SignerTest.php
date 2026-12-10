<?php

declare(strict_types=1);

namespace Abgard\Laravel\Tests;

use Abgard\Laravel\Signer;
use PHPUnit\Framework\TestCase;

final class SignerTest extends TestCase
{
    /** Same vector as internal/auth/vector_test.go and docs/protocol.md. */
    public function test_matches_the_server_vector(): void
    {
        $sig = Signer::sign(
            'test-secret-0123456789abcdef0123456789',
            'POST',
            '/v1/events',
            1765400000,
            'n0nce-0123456789abcd',
            '{"events":[{"kind":"claim.rejected","subjects":{"ip":"203.0.113.7"}}]}',
        );
        $this->assertSame('a10de52e97a926d87462f9f06a46d282b10b270642f5b12b88a87d72d19e7c48', $sig);
    }

    public function test_nonce_is_url_safe_and_long_enough(): void
    {
        $seen = [];
        for ($i = 0; $i < 200; $i++) {
            $n = Signer::nonce();
            $this->assertMatchesRegularExpression('/^[A-Za-z0-9_-]{16,128}$/', $n);
            $seen[$n] = true;
        }
        $this->assertCount(200, $seen);
    }
}
