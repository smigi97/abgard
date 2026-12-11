<?php

return [
    // Turn the client off without removing the middleware.
    'enabled' => env('ABGARD_ENABLED', true),

    // abgard's API listener, e.g. http://abgard:8081 (reach it over a private network).
    'url' => env('ABGARD_URL', ''),

    // Reporting: the source key id and its HMAC secret (32+ bytes).
    'key_id' => env('ABGARD_KEY_ID', ''),
    'source_secret' => env('ABGARD_SOURCE_SECRET', ''),
    'report_timeout' => 1.0,
    'report_connect_timeout' => 0.25,
    // Send reports after the response, so users never wait for abgard.
    'report_after_response' => true,
    // Or send them through a queue (name, e.g. "default") with 3 tries and backoff,
    // so reports survive an abgard restart. Empty = not queued.
    'report_queue' => env('ABGARD_REPORT_QUEUE'),
    'report_queue_connection' => env('ABGARD_REPORT_QUEUE_CONNECTION'), // null = default connection

    // Checking: a token with the "check" scope.
    'check_token' => env('ABGARD_CHECK_TOKEN', ''),
    'check_timeout' => 0.15,          // seconds, total; on timeout the request is allowed
    'check_connect_timeout' => 0.05,
    'check_account' => true,          // also check the authenticated user's id

    // Messages for blocked and throttled requests (JSON {"message": ...} for API calls).
    'messages' => [
        'block' => 'Access denied.',
        'throttle' => 'Too many attempts. Please wait a moment and try again.',
    ],

    // Micro-cache of check answers (seconds). Errors are never cached.
    'cache_ttl' => 2,
    'cache_store' => env('ABGARD_CACHE_STORE'), // null = default store
];
