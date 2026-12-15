<?php

declare(strict_types=1);

namespace Paymos\Flarum;

use RuntimeException;
use Throwable;

/**
 * Structured Paymos domain exception backed by an RFC 9457 ProblemDetails payload.
 */
final class PaymosException extends RuntimeException
{
    public readonly ProblemDetails $problem;

    public function __construct(ProblemDetails $problem, ?Throwable $previous = null)
    {
        $this->problem = $problem;
        parent::__construct(
            Redactor::redact($problem->title . ': ' . $problem->detail),
            $problem->status,
            $previous
        );
    }

    public static function fromCode(
        int $status,
        string $code,
        string $title,
        string $detail,
        ?string $instance = null,
        ?string $field = null,
        ?Throwable $previous = null
    ): self {
        return new self(
            ProblemDetails::fromCode($status, $code, $title, $detail, $instance, $field),
            $previous
        );
    }

    /**
     * @return array<string, mixed>
     */
    public function __debugInfo(): array
    {
        return [
            'status' => $this->problem->status,
            'code' => $this->problem->code,
            'type' => $this->problem->type,
            'title' => $this->problem->title,
            'detail' => $this->problem->detail,
        ];
    }
}
