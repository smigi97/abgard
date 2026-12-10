<?php

declare(strict_types=1);

namespace Abgard\Laravel\Facades;

use Abgard\Laravel\Reporter;
use Illuminate\Support\Facades\Facade;

/**
 * @method static void report(string $kind, array $subjects, array $fields = [], ?string $evidenceRef = null)
 * @method static \Abgard\Laravel\Decision check(array $subjects)
 */
class Abgard extends Facade
{
    protected static function getFacadeAccessor(): string
    {
        return Reporter::class;
    }
}
