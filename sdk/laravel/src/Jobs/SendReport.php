<?php

declare(strict_types=1);

namespace Abgard\Laravel\Jobs;

use Abgard\Laravel\Client;
use Abgard\Laravel\RetryableReportException;
use Illuminate\Bus\Queueable;
use Illuminate\Contracts\Queue\ShouldQueue;
use Psr\Log\LoggerInterface;
use Throwable;

/**
 * Sends one report through the application's queue, so reports survive an
 * abgard restart and no request waits for abgard. The request is signed when
 * the job runs. Network errors, 429 and 5xx are retried with backoff; a
 * permanent refusal (other 4xx) is logged and not retried.
 */
class SendReport implements ShouldQueue
{
    use Queueable;

    public int $tries = 3;

    /** @var array<int, int> */
    public array $backoff = [5, 30];

    public int $timeout = 10;

    /**
     * @param array<string, string> $subjects
     * @param array<string, string|int|float|bool> $fields
     */
    public function __construct(
        public string $kind,
        public array $subjects,
        public array $fields = [],
        public ?string $evidenceRef = null,
        public ?string $occurredAt = null,
    ) {
    }

    public function handle(Client $client): void
    {
        $client->send($this->kind, $this->subjects, $this->fields, $this->evidenceRef, $this->occurredAt);
    }

    public function failed(Throwable $e): void
    {
        $reason = $e instanceof RetryableReportException ? 'abgard unavailable after retries' : $e::class;
        app(LoggerInterface::class)->warning('abgard report dropped', ['kind' => $this->kind, 'reason' => $reason]);
    }
}
