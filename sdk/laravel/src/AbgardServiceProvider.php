<?php

declare(strict_types=1);

namespace Abgard\Laravel;

use Abgard\Laravel\Middleware\AbgardCheck;
use Illuminate\Contracts\Cache\Factory as CacheFactory;
use Illuminate\Http\Client\Factory as Http;
use Illuminate\Routing\Router;
use Illuminate\Support\ServiceProvider;
use Psr\Log\LoggerInterface;

class AbgardServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $this->mergeConfigFrom(__DIR__.'/../config/abgard.php', 'abgard');

        $this->app->singleton(Client::class, function ($app) {
            $config = $app['config']->get('abgard', []);
            $cache = ($config['cache_ttl'] ?? 2) > 0
                ? $app->make(CacheFactory::class)->store($config['cache_store'] ?? null)
                : null;

            return new Client($app->make(Http::class), $cache, $app->make(LoggerInterface::class), $config);
        });
        $this->app->singleton(Reporter::class, fn ($app) => new Reporter($app, $app->make(Client::class)));
    }

    public function boot(Router $router): void
    {
        $router->aliasMiddleware('abgard', AbgardCheck::class);

        if ($this->app->runningInConsole()) {
            $this->publishes([__DIR__.'/../config/abgard.php' => config_path('abgard.php')], 'abgard-config');
        }
    }
}
