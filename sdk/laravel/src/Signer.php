<?php

declare(strict_types=1);

namespace Abgard\Laravel;

/**
 * Signs ingest requests exactly like the abgard server verifies them:
 *
 *   HMAC-SHA256(secret, METHOD \n REQUEST_URI \n TIMESTAMP \n NONCE \n hex(sha256(body)))
 *
 * Framework-free so it can be tested on its own. See docs/protocol.md.
 */
final class Signer
{
    public static function sign(string $secret, string $method, string $requestUri, int $timestamp, string $nonce, string $body): string
    {
        $message = $method."\n".$requestUri."\n".$timestamp."\n".$nonce."\n".hash('sha256', $body);

        return hash_hmac('sha256', $message, $secret);
    }

    /** 24 URL-safe characters from 18 random bytes. */
    public static function nonce(): string
    {
        return rtrim(strtr(base64_encode(random_bytes(18)), '+/', '-_'), '=');
    }

    /**
     * Headers for a signed request.
     *
     * @return array<string, string>
     */
    public static function headers(string $keyId, string $secret, string $method, string $requestUri, string $body, ?int $timestamp = null, ?string $nonce = null): array
    {
        $timestamp ??= time();
        $nonce ??= self::nonce();

        return [
            'AG-Key-Id' => $keyId,
            'AG-Timestamp' => (string) $timestamp,
            'AG-Nonce' => $nonce,
            'AG-Signature' => self::sign($secret, $method, $requestUri, $timestamp, $nonce, $body),
        ];
    }
}
