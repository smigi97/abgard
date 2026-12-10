<?php

declare(strict_types=1);

namespace Abgard\Laravel\Tests;

use Abgard\Laravel\AbgardServiceProvider;
use Illuminate\Support\Facades\Route;
use Orchestra\Testbench\TestCase as Orchestra;

abstract class TestCase extends Orchestra
{
    public const SECRET = 'source-secret-for-tests-0123456789abcdef';

    protected function getPackageProviders($app): array
    {
        return [AbgardServiceProvider::class];
    }

    protected function defineEnvironment($app): void
    {
        $app['config']->set('cache.default', 'array');
        $app['config']->set('abgard', array_merge($app['config']->get('abgard', []), [
            'url' => 'http://abgard.test:8081',
            'key_id' => 'shop-1',
            'source_secret' => self::SECRET,
            'check_token' => 'check-token-for-tests-0123456789abcdef',
            'report_after_response' => false,
        ]));
    }

    protected function defineRoutes($router): void
    {
        Route::middleware('abgard')->get('/protected', function () {
            $r = request();

            return response()->json([
                'ok' => true,
                'challenge' => $r->attributes->get('abgard.challenge', false),
                'would' => $r->attributes->get('abgard.would'),
            ]);
        });
    }
}
