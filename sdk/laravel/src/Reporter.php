<?php

declare(strict_types=1);

namespace Abgard\Laravel;

use Illuminate\Contracts\Foundation\Application;

/**
 * report() entry point. By default events are sent after the response has
 * been sent (app terminating), so reporting never slows the user's request.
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
        if (! $this->shouldDefer()) {
            $this->client->report($kind, $subjects, $fields, $evidenceRef);

            return;
        }
        $this->app->terminating(fn () => $this->client->report($kind, $subjects, $fields, $evidenceRef));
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
