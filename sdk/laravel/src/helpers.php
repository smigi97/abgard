<?php

declare(strict_types=1);

use Abgard\Laravel\Reporter;

if (! function_exists('abgard_report')) {
    /**
     * Report an abuse event to abgard, e.g.
     *   abgard_report('claim.rejected', ['ip' => $request->ip(), 'wallet' => $wallet], ['tx_hash' => $hash]);
     *
     * @param array<string, string|int> $subjects
     * @param array<string, string|int|float|bool> $fields
     */
    function abgard_report(string $kind, array $subjects, array $fields = [], ?string $evidenceRef = null): void
    {
        app(Reporter::class)->report($kind, $subjects, $fields, $evidenceRef);
    }
}
