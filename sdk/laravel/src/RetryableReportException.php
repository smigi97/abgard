<?php

declare(strict_types=1);

namespace Abgard\Laravel;

use RuntimeException;

/** A report failed in a way that may succeed later (network, 429, 5xx). */
final class RetryableReportException extends RuntimeException
{
}
