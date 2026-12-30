<?php

declare(strict_types=1);

namespace Paymos\Flarum;

use Laminas\Diactoros\Response;
use Laminas\Diactoros\Stream;
use Psr\Http\Message\ResponseInterface;

/**
 * RFC 9457 Problem Details envelope with automatic secret redaction and PSR-7 response builder.
 */
final class ProblemDetails
{
    public readonly string $type;
    public readonly string $title;
    public readonly int $status;
    public readonly string $detail;
    public readonly string $code;
    public readonly ?string $instance;
    public readonly ?string $field;

    /** @var list<array{code:string, field:?string, message:string}> */
    public readonly array $errors;

    /**
     * @param list<array{code:string, field:?string, message:string}> $errors
     */
    public function __construct(
        int $status,
        string $code,
        string $title,
        string $detail,
        ?string $type = null,
        ?string $instance = null,
        ?string $field = null,
        array $errors = []
    ) {
        $safeCode = self::sanitizeCode($code);
        $this->status = ($status >= 400 && $status <= 599) ? $status : 500;
        $this->code = $safeCode;
        $this->type = self::resolveType($type, $safeCode);
        $this->title = Redactor::redact(Constants::safeSubstr(trim($title), 160));
        $this->detail = Redactor::redact(Constants::safeSubstr(trim($detail), 500));
        $this->instance = ($instance !== null && trim($instance) !== '')
            ? Redactor::redact(Constants::safeSubstr(trim($instance), 256))
            : null;
        $this->field = ($field !== null && trim($field) !== '')
            ? Redactor::redact(Constants::safeSubstr(trim($field), 128))
            : null;

        $sanitizedErrors = [];
        foreach ($errors as $item) {
            if (!is_array($item)) {
                continue;
            }
            $itemCode = isset($item['code']) && is_string($item['code'])
                ? self::sanitizeCode($item['code'])
                : 'invalid_field';
            $itemField = isset($item['field']) && is_string($item['field']) && trim($item['field']) !== ''
                ? Redactor::redact(Constants::safeSubstr(trim($item['field']), 128))
                : null;
            $itemMessage = isset($item['message']) && is_string($item['message'])
                ? Redactor::redact(Constants::safeSubstr(trim($item['message']), 256))
                : 'Invalid value.';
            $sanitizedErrors[] = [
                'code' => $itemCode,
                'field' => $itemField,
                'message' => $itemMessage,
            ];
            if (count($sanitizedErrors) >= 50) {
                break;
            }
        }
        $this->errors = $sanitizedErrors;
    }

    public static function fromCode(
        int $status,
        string $code,
        string $title,
        string $detail,
        ?string $instance = null,
        ?string $field = null
    ): self {
        return new self($status, $code, $title, $detail, null, $instance, $field);
    }

    /**
     * Uniform generic 401 problem response with zero secret-presence or timestamp-window oracle.
     */
    public static function invalidSignature(): self
    {
        return new self(
            401,
            'invalid_webhook_signature',
            'Unauthorized',
            'Webhook signature verification failed.'
        );
    }

    /**
     * Parse an upstream RFC 9457 Problem Details response safely with secret redaction.
     */
    public static function fromApiResponse(int $status, string $rawBody, ?string $instance = null): self
    {
        $resolvedStatus = ($status >= 400 && $status <= 599) ? $status : 502;
        $defaultCode = self::defaultCodeForStatus($resolvedStatus);
        $defaultTitle = self::defaultTitleForStatus($resolvedStatus);
        $defaultDetail = 'Upstream Paymos API request failed.';

        if ($rawBody !== '' && strlen($rawBody) <= Constants::MAX_API_RESPONSE_BYTES) {
            try {
                $decoded = json_decode($rawBody, true, Constants::MAX_JSON_DEPTH, JSON_THROW_ON_ERROR);
            } catch (\JsonException) {
                $decoded = null;
            }

            if (is_array($decoded) && !array_is_list($decoded)) {
                $code = isset($decoded['code']) && is_string($decoded['code']) && trim($decoded['code']) !== ''
                    ? $decoded['code']
                    : $defaultCode;
                $title = isset($decoded['title']) && is_string($decoded['title']) && trim($decoded['title']) !== ''
                    ? $decoded['title']
                    : $defaultTitle;
                $detail = isset($decoded['detail']) && is_string($decoded['detail']) && trim($decoded['detail']) !== ''
                    ? $decoded['detail']
                    : $defaultDetail;
                $type = isset($decoded['type']) && is_string($decoded['type']) && trim($decoded['type']) !== ''
                    ? $decoded['type']
                    : null;
                $field = isset($decoded['field']) && is_string($decoded['field'])
                    ? $decoded['field']
                    : null;

                $errors = [];
                if (isset($decoded['errors']) && is_array($decoded['errors'])) {
                    foreach ($decoded['errors'] as $entry) {
                        if (!is_array($entry)) {
                            continue;
                        }
                        $errors[] = [
                            'code' => is_string($entry['code'] ?? null) ? $entry['code'] : 'validation_error',
                            'field' => is_string($entry['field'] ?? null) ? $entry['field'] : null,
                            'message' => is_string($entry['message'] ?? null) ? $entry['message'] : 'Invalid value.',
                        ];
                    }
                }

                return new self(
                    $resolvedStatus,
                    $code,
                    $title,
                    $detail,
                    $type,
                    $instance,
                    $field,
                    $errors
                );
            }
        }

        return new self($resolvedStatus, $defaultCode, $defaultTitle, $defaultDetail, null, $instance);
    }

    /**
     * @return array<string, mixed>
     */
    public function toArray(): array
    {
        $payload = [
            'type' => $this->type,
            'title' => $this->title,
            'status' => $this->status,
            'detail' => $this->detail,
            'code' => $this->code,
        ];

        if ($this->instance !== null) {
            $payload['instance'] = $this->instance;
        }
        if ($this->field !== null) {
            $payload['field'] = $this->field;
        }
        if ($this->errors !== []) {
            $payload['errors'] = $this->errors;
        }

        return $payload;
    }

    public function toJson(): string
    {
        return json_encode(
            $this->toArray(),
            JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE
        );
    }

    /**
     * Build a hardened PSR-7 RFC 9457 Problem Details HTTP response.
     *
     * @param array<string, string> $extraHeaders
     */
    public function toResponse(array $extraHeaders = []): ResponseInterface
    {
        $resource = fopen('php://temp', 'r+');
        if ($resource === false) {
            throw new \RuntimeException('Unable to open temporary stream for ProblemDetails response.');
        }
        fwrite($resource, $this->toJson());
        rewind($resource);

        return new Response(
            new Stream($resource),
            $this->status,
            self::responseHeaders($extraHeaders)
        );
    }

    /**
     * Security-hardened RFC 9457 HTTP response headers.
     *
     * @param array<string, string> $extraHeaders
     * @return array<string, string>
     */
    public static function responseHeaders(array $extraHeaders = []): array
    {
        $headers = [
            'Content-Type' => 'application/problem+json; charset=utf-8',
            'X-Content-Type-Options' => 'nosniff',
            'Cache-Control' => 'no-store',
        ];

        foreach ($extraHeaders as $name => $value) {
            $cleanName = trim((string) $name);
            $cleanValue = trim((string) $value);
            if (
                $cleanName === ''
                || preg_match('/[\r\n\0]/', $cleanName) === 1
                || preg_match('/[\r\n\0]/', $cleanValue) === 1
                || strtolower($cleanName) === 'content-type'
            ) {
                continue;
            }
            $headers[$cleanName] = $cleanValue;
        }

        return $headers;
    }

    public static function defaultCodeForStatus(int $status): string
    {
        return match ($status) {
            400 => 'validation',
            401 => 'authentication',
            403 => 'permission',
            404 => 'not_found',
            405 => 'method_not_allowed',
            409 => 'conflict',
            410 => 'gone',
            413 => 'payload_too_large',
            429 => 'rate_limit',
            500 => 'server',
            502 => 'upstream_error',
            503 => 'unavailable',
            default => $status >= 500 ? 'server' : 'bad_request',
        };
    }

    public static function defaultTitleForStatus(int $status): string
    {
        return match ($status) {
            400 => 'Bad Request',
            401 => 'Unauthorized',
            403 => 'Forbidden',
            404 => 'Not Found',
            405 => 'Method Not Allowed',
            409 => 'Conflict',
            410 => 'Gone',
            413 => 'Payload Too Large',
            429 => 'Too Many Requests',
            500 => 'Internal Server Error',
            502 => 'Bad Gateway',
            503 => 'Service Unavailable',
            default => $status >= 500 ? 'Server Error' : 'Client Error',
        };
    }

    private static function sanitizeCode(string $code): string
    {
        $normalized = strtolower(trim($code));
        $normalized = preg_replace('/[^a-z0-9_-]/', '_', $normalized) ?? 'internal_error';
        $normalized = trim($normalized, '_');

        return $normalized !== '' ? Constants::safeSubstr($normalized, 64) : 'internal_error';
    }

    private static function resolveType(?string $type, string $safeCode): string
    {
        if ($type !== null) {
            $trimmed = trim($type);
            if ($trimmed === 'about:blank') {
                return 'about:blank';
            }
            if (str_starts_with($trimmed, Constants::PROBLEM_TYPE_BASE)) {
                return Constants::PROBLEM_TYPE_BASE . self::sanitizeCode(substr($trimmed, strlen(Constants::PROBLEM_TYPE_BASE)));
            }
        }

        return Constants::PROBLEM_TYPE_BASE . $safeCode;
    }
}
