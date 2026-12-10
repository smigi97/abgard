<?php

declare(strict_types=1);

namespace Abgard\Laravel;

/** The answer to a check. */
final class Decision
{
    public const ALLOW = 'allow';
    public const THROTTLE = 'throttle';
    public const CHALLENGE = 'challenge';
    public const BLOCK = 'block';

    private const KNOWN = [self::ALLOW, self::THROTTLE, self::CHALLENGE, self::BLOCK];

    public function __construct(
        public readonly string $action,
        public readonly ?int $until = null,       // unix time the decision expires
        public readonly bool $dryRun = false,
        public readonly ?string $would = null,    // what dry-run would have done
        public readonly bool $failedOpen = false,  // abgard could not be asked
    ) {
    }

    public static function failOpen(): self
    {
        return new self(self::ALLOW, failedOpen: true);
    }

    /** Builds a decision from the /v1/check JSON; anything unexpected fails open. */
    public static function fromResponse(mixed $json): self
    {
        if (! is_array($json) || ! is_string($json['action'] ?? null) || ! in_array($json['action'], self::KNOWN, true)) {
            return self::failOpen();
        }
        $until = null;
        if (is_string($json['until'] ?? null) && ($t = strtotime($json['until'])) !== false) {
            $until = $t;
        }
        $would = is_string($json['would'] ?? null) && in_array($json['would'], self::KNOWN, true) ? $json['would'] : null;

        return new self($json['action'], $until, (bool) ($json['dry_run'] ?? false), $would);
    }

    public function blocks(): bool
    {
        return $this->action === self::BLOCK;
    }

    public function throttles(): bool
    {
        return $this->action === self::THROTTLE;
    }

    public function challenges(): bool
    {
        return $this->action === self::CHALLENGE;
    }

    /** Seconds until the decision expires, clamped to 1..3600. */
    public function retryAfter(?int $now = null): int
    {
        if ($this->until === null) {
            return 60;
        }

        return max(1, min(3600, $this->until - ($now ?? time())));
    }
}
