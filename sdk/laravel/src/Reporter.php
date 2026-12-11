<?php

declare(strict_types=1);

namespace Abgard\Laravel;

use Abgard\Laravel\Jobs\SendReport;
use Illuminate\Contracts\Bus\Dispatcher;
use Illuminate\Contracts\Foundation\Application;

/**
 * report() entry point. With `report_queue` set, events go through the app's
 * queue with retries. Otherwise they are sent after the response (app
 * terminating), so reporting never slows the user's request.
 */
class Reporter
{
    public function __construct(private readonly Application $app, private readonly Client $client)
    {
    }

    /**
     * @param array<string, string|int> $subjects
     * @param array<string, string|int|float|bool> $fields
     */
    public function report(string $kind, array $subjects, array $fields = [], ?string $evidenceRef = null): void
    {
        if (! $this->client->enabled() || $subjects === []) {
            return;
        }
        $occurredAt = gmdate('Y-m-d\TH:i:s\Z');
        $queue = config('abgard.report_queue');
        if (is_string($queue) && $queue !== '') {
            // Queued: retried with backoff, signed when the job runs. Never throws.
            try {
                $job = (new SendReport($kind, array_map('strval', $subjects), $fields, $evidenceRef, $occurredAt))->onQueue($queue);
                $connection = config('abgard.report_queue_connection');
                if (is_string($connection) && $connection !== '') {
                    $job->onConnection($connection);
                }
                $this->app->make(Dispatcher::class)->dispatch($job);
            } catch (\Throwable $e) {
                $this->client->report($kind, $subjects, $fields, $evidenceRef, $occurredAt);
            }

            return;
        }
        if (! $this->shouldDefer()) {
            $this->client->report($kind, $subjects, $fields, $evidenceRef, $occurredAt);

            return;
        }
        $this->app->terminating(fn () => $this->client->report($kind, $subjects, $fields, $evidenceRef, $occurredAt));
    }

    /** Defer to after the response in web requests; console runs report at once. */
    protected function shouldDefer(): bool
    {
        return (bool) config('abgard.report_after_response', true) && ! $this->app->runningInConsole();
    }

    /** @param array<string, string|int> $subjects */
    public function check(array $subjects): Decision
    {
        return $this->client->check($subjects);
    }
}
