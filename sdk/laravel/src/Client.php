<?php

declare(strict_types=1);

namespace Abgard\Laravel;

use Illuminate\Contracts\Cache\Repository as Cache;
use Illuminate\Http\Client\Factory as Http;
use Psr\Log\LoggerInterface;
use Throwable;

/**
 * Talks to abgard. Every failure fails open: check() answers allow and
 * report() returns false. Secrets are never logged.
 */
class Client
{
    /** @param array<string, mixed> $config */
    public function __construct(
        private readonly Http $http,
        private readonly ?Cache $cache,
        private readonly LoggerInterface $log,
        private readonly array $config,
    ) {
    }

    public function enabled(): bool
    {
        return (bool) ($this->config['enabled'] ?? true) && ($this->config['url'] ?? '') !== '';
    }

    /**
     * Reports one event and never throws. Subjects are identifiers (ip, account,
     * wallet, email...); fields are evidence values. Which subjects abgard trusts
     * as proven is decided by the server's source config, not here.
     *
     * @param array<string, string|int> $subjects
     * @param array<string, string|int|float|bool> $fields
     */
    public function report(string $kind, array $subjects, array $fields = [], ?string $evidenceRef = null, ?string $occurredAt = null): bool
    {
        try {
            return $this->send($kind, $subjects, $fields, $evidenceRef, $occurredAt);
        } catch (Throwable $e) {
            $this->log->warning('abgard report failed', ['kind' => $kind, 'error' => $e::class]);

            return false;
        }
    }

    /**
     * Sends one event, signed at the moment of sending (the server accepts a
     * ±60 s window, so a queued report must be signed when it runs, not when it
     * was queued). Returns true when accepted, false when abgard refused it for
     * good (other 4xx: retrying cannot help). Throws RetryableReportException on
     * network errors, 429 and 5xx, so a queue job can retry.
     *
     * @param array<string, string|int> $subjects
     * @param array<string, string|int|float|bool> $fields
     */
    public function send(string $kind, array $subjects, array $fields = [], ?string $evidenceRef = null, ?string $occurredAt = null): bool
    {
        if (! $this->enabled() || $subjects === []) {
            return false;
        }
        $event = ['kind' => $kind, 'subjects' => array_map('strval', $subjects)];
        if ($fields !== []) {
            $event['fields'] = $fields;
        }
        if ($evidenceRef !== null) {
            $event['evidence_ref'] = $evidenceRef;
        }
        if ($occurredAt !== null) {
            $event['occurred_at'] = $occurredAt;
        }
        $body = json_encode(['events' => [$event]], JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
        $url = $this->url('/v1/events');

        try {
            $response = $this->http
                ->withHeaders(Signer::headers(
                    (string) $this->config['key_id'],
                    (string) $this->config['source_secret'],
                    'POST',
                    $this->requestUri($url),
                    $body,
                ))
                ->connectTimeout((float) ($this->config['report_connect_timeout'] ?? 0.25))
                ->timeout((float) ($this->config['report_timeout'] ?? 1.0))
                ->withBody($body, 'application/json')
                ->post($url);
        } catch (Throwable $e) {
            throw new RetryableReportException('abgard unreachable: '.$e::class, 0, $e);
        }
        $status = $response->status();
        if ($status === 202) {
            return true;
        }
        if ($status === 429 || $status >= 500) {
            throw new RetryableReportException('abgard answered '.$status);
        }
        $this->log->warning('abgard report rejected', ['status' => $status, 'kind' => $kind]);

        return false;
    }

    /**
     * Asks abgard about the given subjects (kind => value, at most four).
     * Answers are cached briefly; failures are never cached and fail open.
     *
     * @param array<string, string|int> $subjects
     */
    public function check(array $subjects): Decision
    {
        $subjects = array_filter(array_map('strval', $subjects), static fn (string $v) => $v !== '');
        if (! $this->enabled() || $subjects === []) {
            return new Decision(Decision::ALLOW);
        }
        ksort($subjects);
        $subjects = array_slice($subjects, 0, 4, true);
        $ttl = (float) ($this->config['cache_ttl'] ?? 2);
        // The key is a hash so identifiers do not appear in cache key names.
        $key = 'abgard:check:'.hash('sha256', json_encode($subjects, JSON_THROW_ON_ERROR));
        if ($this->cache !== null && $ttl > 0) {
            $hit = $this->cache->get($key);
            if (is_array($hit)) {
                return Decision::fromResponse($hit);
            }
        }

        try {
            $response = $this->http
                ->withToken((string) $this->config['check_token'])
                ->acceptJson()
                ->connectTimeout((float) ($this->config['check_connect_timeout'] ?? 0.05))
                ->timeout((float) ($this->config['check_timeout'] ?? 0.15))
                ->get($this->url('/v1/check'), $subjects);
            if ($response->status() !== 200) {
                $this->log->warning('abgard check failed open', ['status' => $response->status()]);

                return Decision::failOpen();
            }
            $json = $response->json();
            $decision = Decision::fromResponse($json);
            if (! $decision->failedOpen && $this->cache !== null && $ttl > 0) {
                $this->cache->put($key, $json, (int) max(1, ceil($ttl)));
            }

            return $decision;
        } catch (Throwable $e) {
            $this->log->warning('abgard check failed open', ['error' => $e::class]);

            return Decision::failOpen();
        }
    }

    private function url(string $path): string
    {
        return rtrim((string) $this->config['url'], '/').$path;
    }

    /** The request URI the server sees, which the signature covers. */
    private function requestUri(string $url): string
    {
        $parts = parse_url($url);
        $uri = $parts['path'] ?? '/';
        if (isset($parts['query'])) {
            $uri .= '?'.$parts['query'];
        }

        return $uri;
    }
}
