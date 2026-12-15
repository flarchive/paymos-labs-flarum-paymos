<?php

declare(strict_types=1);

namespace Paymos\Flarum;

/**
 * Fail-closed zero-oracle verifier for Paymos X-Webhook-Signature deliveries.
 *
 * Security invariants:
 * - Constant-time HMAC-SHA256 verification via hash_hmac() + hash_equals().
 * - Supports primary + optional secondary rotating secret and up to 10 v1= signatures per header.
 * - Non-short-circuiting evaluation across all secrets and v1= candidates.
 * - Uniform 401 invalid_webhook_signature error on missing/empty/wrong secrets, bad headers, or timestamp skew.
 * - Strict raw t integer (positive integer, no leading zeros), tolerance 1..3600s (default 300s).
 * - Enforces header cap (4096 B), body cap (2 MiB), and valid UTF-8 body encoding.
 */
final class WebhookVerifier
{
    /** @var list<string> */
    private array $secrets;
    private int $toleranceSeconds;
    private int $maxBodyBytes;

    /** @var callable(): int */
    private $clock;

    /**
     * @param string|list<string|null>|null $secrets Primary webhook secret or list of active secrets (primary + secondary).
     * @param callable(): int|null $clock            Optional Unix-seconds clock for deterministic tests.
     */
    public function __construct(
        string|array|null $secrets,
        int $toleranceSeconds = Constants::DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
        int $maxBodyBytes = Constants::MAX_WEBHOOK_BODY_BYTES,
        ?callable $clock = null
    ) {
        if (
            $toleranceSeconds < Constants::MIN_WEBHOOK_TOLERANCE_SECONDS
            || $toleranceSeconds > Constants::MAX_WEBHOOK_TOLERANCE_SECONDS
        ) {
            throw PaymosException::fromCode(
                400,
                'invalid_webhook_tolerance',
                'Invalid Webhook Tolerance',
                'Webhook tolerance must be between '
                    . Constants::MIN_WEBHOOK_TOLERANCE_SECONDS
                    . ' and '
                    . Constants::MAX_WEBHOOK_TOLERANCE_SECONDS
                    . ' seconds.'
            );
        }
        if ($maxBodyBytes < 64 || $maxBodyBytes > Constants::MAX_WEBHOOK_BODY_BYTES) {
            throw PaymosException::fromCode(
                400,
                'invalid_max_body_bytes',
                'Invalid Webhook Body Limit',
                'Webhook body size limit is out of permitted bounds.'
            );
        }

        $rawList = is_array($secrets) ? $secrets : ($secrets === null ? [] : [$secrets]);
        $cleanSecrets = [];
        foreach ($rawList as $candidate) {
            if (!is_string($candidate)) {
                continue;
            }
            if (preg_match('/[\x00-\x1F\x7F]/', $candidate) === 1) {
                throw PaymosException::fromCode(
                    400,
                    'invalid_webhook_secret',
                    'Invalid Webhook Secret',
                    'Webhook secret must not contain control characters.'
                );
            }
            $trimmed = trim($candidate);
            if ($trimmed === '') {
                continue;
            }
            if (preg_match('/\s/', $trimmed) === 1) {
                throw PaymosException::fromCode(
                    400,
                    'invalid_webhook_secret',
                    'Invalid Webhook Secret',
                    'Webhook secret must not contain whitespace or control characters.'
                );
            }
            $cleanSecrets[] = $trimmed;
        }

        $this->secrets = array_values(array_unique($cleanSecrets));
        $this->toleranceSeconds = $toleranceSeconds;
        $this->maxBodyBytes = $maxBodyBytes;
        $this->clock = $clock ?? static fn(): int => time();
    }

    /**
     * @return array<string, mixed>
     */
    public function __debugInfo(): array
    {
        return [
            'secret_count' => count($this->secrets),
            'secrets' => '[REDACTED]',
            'tolerance_seconds' => $this->toleranceSeconds,
            'max_body_bytes' => $this->maxBodyBytes,
        ];
    }

    public function hasSecrets(): bool
    {
        return $this->secrets !== [];
    }

    public function getToleranceSeconds(): int
    {
        return $this->toleranceSeconds;
    }

    public function getMaxBodyBytes(): int
    {
        return $this->maxBodyBytes;
    }

    /**
     * Extract the single canonical X-Webhook-Signature header value from an HTTP header map.
     *
     * Fails closed with uniform 401 invalid_webhook_signature if missing, empty, or duplicated.
     *
     * @param array<string, string|list<string|null>> $headers
     */
    public static function extractSignatureHeader(array $headers): string
    {
        $matches = [];
        foreach ($headers as $name => $value) {
            if (strtolower(trim((string) $name)) !== 'x-webhook-signature') {
                continue;
            }
            if (is_array($value)) {
                if (count($value) !== 1) {
                    throw new PaymosException(ProblemDetails::invalidSignature());
                }
                $first = reset($value);
                $matches[] = is_string($first) ? $first : '';
            } else {
                $matches[] = (string) $value;
            }
        }

        if (count($matches) !== 1) {
            throw new PaymosException(ProblemDetails::invalidSignature());
        }

        $rawHeader = $matches[0];
        if (!self::isValidUtf8($rawHeader) || preg_match('/[\x00-\x08\x0A-\x1F\x7F]/', $rawHeader) === 1) {
            throw new PaymosException(ProblemDetails::invalidSignature());
        }

        // Trim only RFC 9110 optional whitespace (SP / HTAB), then reject any embedded control/tab characters.
        $header = trim($rawHeader, " \t");
        if ($header === '' || str_contains($header, "\t")) {
            throw new PaymosException(ProblemDetails::invalidSignature());
        }

        return $header;
    }

    /**
     * Compute a canonical X-Webhook-Signature header value for testing or tooling.
     */
    public static function sign(string $rawBody, string $secret, int $timestamp): string
    {
        $trimmedSecret = trim($secret);
        if ($trimmedSecret === '' || preg_match('/[\x00-\x1F\x7F\s]/', $trimmedSecret) === 1) {
            throw PaymosException::fromCode(
                400,
                'invalid_webhook_secret',
                'Invalid Webhook Secret',
                'Webhook secret is required and must not contain whitespace or control characters.'
            );
        }
        if ($timestamp < 1) {
            throw PaymosException::fromCode(
                400,
                'invalid_timestamp',
                'Invalid Timestamp',
                'Webhook signature timestamp must be a positive Unix epoch.'
            );
        }

        $digest = hash_hmac('sha256', $timestamp . '.' . $rawBody, $trimmedSecret);

        return 't=' . $timestamp . ',v1=' . $digest;
    }

    /**
     * Check whether a byte string is valid UTF-8.
     */
    public static function isValidUtf8(string $value): bool
    {
        return preg_match('//u', $value) === 1;
    }

    /**
     * Strictly verify a raw UTF-8 webhook payload against X-Webhook-Signature.
     *
     * @return array{timestamp:int, matched_signatures:int}
     */
    public function verifyStrict(string $rawBody, string $signatureHeader, ?int $now = null): array
    {
        if (strlen($rawBody) > $this->maxBodyBytes) {
            throw PaymosException::fromCode(
                413,
                'payload_too_large',
                'Payload Too Large',
                'Webhook payload exceeds maximum permitted size.'
            );
        }

        $currentTime = $now ?? ($this->clock)();
        $parsed = self::tryParseSignatureHeader($signatureHeader);

        if ($parsed === null) {
            $dummy = hash_hmac('sha256', $currentTime . '.' . $rawBody, $this->secrets[0] ?? 'unconfigured');
            hash_equals($dummy, str_repeat('0', 64));
            throw new PaymosException(ProblemDetails::invalidSignature());
        }

        $timestamp = $parsed['timestamp'];
        $signatures = $parsed['signatures'];
        $withinWindow = abs($currentTime - $timestamp) <= $this->toleranceSeconds;

        if ($this->secrets === []) {
            $dummy = hash_hmac('sha256', $timestamp . '.' . $rawBody, 'unconfigured');
            hash_equals($dummy, $signatures[0]);
            throw new PaymosException(ProblemDetails::invalidSignature());
        }

        $signedPayload = $timestamp . '.' . $rawBody;
        $matchedCount = 0;

        // Evaluate every configured secret against every v1= signature without short-circuiting.
        foreach ($this->secrets as $secret) {
            $expected = hash_hmac('sha256', $signedPayload, $secret);
            foreach ($signatures as $candidate) {
                if (hash_equals($expected, $candidate)) {
                    $matchedCount++;
                }
            }
        }

        if (!$withinWindow || $matchedCount === 0) {
            throw new PaymosException(ProblemDetails::invalidSignature());
        }

        if (!self::isValidUtf8($rawBody)) {
            throw PaymosException::fromCode(
                400,
                'invalid_webhook_encoding',
                'Bad Request',
                'Webhook payload must be valid UTF-8.'
            );
        }

        return [
            'timestamp' => $timestamp,
            'matched_signatures' => $matchedCount,
        ];
    }

    /**
     * Boolean convenience wrapper around verifyStrict().
     */
    public function verify(string $rawBody, string $signatureHeader, ?int $now = null): bool
    {
        try {
            $this->verifyStrict($rawBody, $signatureHeader, $now);

            return true;
        } catch (PaymosException) {
            return false;
        }
    }

    /**
     * Verify exact raw bytes FIRST, then depth-bounded JSON decode and validate
     * the Paymos webhook envelope schema.
     *
     * @param list<int> $allowedVersions Supported envelope schema versions (default: [1, 2]).
     * @return array{timestamp:int, matched_signatures:int, payload:array<string, mixed>}
     */
    public function verifyAndParseWithMetadata(
        string $rawBody,
        string $signatureHeader,
        ?int $now = null,
        array $allowedVersions = [1, 2]
    ): array {
        $verified = $this->verifyStrict($rawBody, $signatureHeader, $now);

        if (trim($rawBody) === '') {
            throw PaymosException::fromCode(
                400,
                'invalid_webhook_payload',
                'Bad Request',
                'Webhook body must be a non-empty JSON object.'
            );
        }

        try {
            $decodedObject = json_decode($rawBody, false, Constants::MAX_JSON_DEPTH, JSON_THROW_ON_ERROR);
            $decoded = json_decode($rawBody, true, Constants::MAX_JSON_DEPTH, JSON_THROW_ON_ERROR);
        } catch (\JsonException) {
            throw PaymosException::fromCode(
                400,
                'invalid_webhook_json',
                'Bad Request',
                'Webhook body is not valid JSON or exceeds maximum nesting depth.'
            );
        }

        if (!($decodedObject instanceof \stdClass) || !is_array($decoded) || $decoded === []) {
            throw PaymosException::fromCode(
                400,
                'invalid_webhook_payload',
                'Bad Request',
                'Webhook payload must be a JSON object.'
            );
        }

        $eventId = $decoded['event_id'] ?? null;
        if (
            !is_string($eventId)
            || $eventId === ''
            || $eventId !== trim($eventId)
            || preg_match('/[\x00-\x1F\x7F\s]/', $eventId) === 1
            || strlen($eventId) > 128
        ) {
            throw PaymosException::fromCode(
                400,
                'invalid_webhook_envelope',
                'Bad Request',
                'Webhook payload requires a valid string event_id.'
            );
        }

        $eventType = $decoded['event_type'] ?? null;
        if (!is_string($eventType) || preg_match('/^[a-z0-9._-]{3,128}$/', $eventType) !== 1) {
            throw PaymosException::fromCode(
                400,
                'invalid_webhook_envelope',
                'Bad Request',
                'Webhook payload requires a valid string event_type.'
            );
        }

        $version = $decoded['version'] ?? null;
        if (!is_int($version) || !in_array($version, $allowedVersions, true)) {
            throw PaymosException::fromCode(
                400,
                'unsupported_webhook_version',
                'Bad Request',
                'Webhook payload schema version is missing or unsupported.'
            );
        }

        $occurredAt = $decoded['occurred_at'] ?? null;
        if (!is_int($occurredAt) || $occurredAt < 0) {
            throw PaymosException::fromCode(
                400,
                'invalid_webhook_envelope',
                'Bad Request',
                'Webhook payload requires a non-negative integer occurred_at timestamp.'
            );
        }

        if (!property_exists($decodedObject, 'data') || !($decodedObject->data instanceof \stdClass)) {
            throw PaymosException::fromCode(
                400,
                'invalid_webhook_envelope',
                'Bad Request',
                'Webhook payload requires an object data field.'
            );
        }

        return [
            'timestamp' => $verified['timestamp'],
            'matched_signatures' => $verified['matched_signatures'],
            'payload' => $decoded,
        ];
    }

    /**
     * Verify exact raw bytes FIRST, then return the decoded and validated webhook envelope.
     *
     * @param list<int> $allowedVersions Supported envelope schema versions (default: [1, 2]).
     * @return array<string, mixed>
     */
    public function verifyAndParse(
        string $rawBody,
        string $signatureHeader,
        ?int $now = null,
        array $allowedVersions = [1, 2]
    ): array {
        return $this->verifyAndParseWithMetadata($rawBody, $signatureHeader, $now, $allowedVersions)['payload'];
    }

    /**
     * Strictly parse a Paymos X-Webhook-Signature header: t={unix},v1={64-lower-hex}[,v1=...].
     *
     * @return array{timestamp:int, signatures:list<string>}
     */
    public static function parseSignatureHeader(string $signatureHeader): array
    {
        $parsed = self::tryParseSignatureHeader($signatureHeader);
        if ($parsed === null) {
            throw new PaymosException(ProblemDetails::invalidSignature());
        }

        return $parsed;
    }

    /**
     * @return array{timestamp:int, signatures:list<string>}|null
     */
    private static function tryParseSignatureHeader(string $signatureHeader): ?array
    {
        if (strlen($signatureHeader) > Constants::MAX_WEBHOOK_HEADER_BYTES) {
            return null;
        }

        if (!self::isValidUtf8($signatureHeader) || preg_match('/[\x00-\x1F\x7F]/', $signatureHeader) === 1) {
            return null;
        }

        $header = trim($signatureHeader, " \t");
        if ($header === '' || strlen($header) > Constants::MAX_WEBHOOK_HEADER_BYTES) {
            return null;
        }

        $timestamp = null;
        $signatures = [];
        $parts = explode(',', $header, Constants::MAX_WEBHOOK_HEADER_SEGMENTS + 2);
        if (count($parts) > Constants::MAX_WEBHOOK_HEADER_SEGMENTS) {
            return null;
        }

        foreach ($parts as $rawPart) {
            $part = trim($rawPart);
            if ($part === '' || !str_contains($part, '=')) {
                return null;
            }

            [$key, $value] = explode('=', $part, 2);

            if ($key === '' || $value === '' || preg_match('/\s/', $key) === 1 || preg_match('/\s/', $value) === 1) {
                return null;
            }

            if ($key === 't') {
                if ($timestamp !== null) {
                    return null;
                }
                if (preg_match('/^[1-9][0-9]*$/', $value) !== 1) {
                    return null;
                }
                $parsedTs = filter_var($value, FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]);
                if (!is_int($parsedTs)) {
                    return null;
                }
                $timestamp = $parsedTs;
            } elseif ($key === 'v1') {
                if (preg_match('/^[0-9a-f]{64}$/', $value) !== 1) {
                    return null;
                }
                if (count($signatures) >= Constants::MAX_WEBHOOK_SIGNATURES_PER_HEADER) {
                    return null;
                }
                $signatures[] = $value;
            } elseif (preg_match('/^[a-z][a-z0-9_]{0,15}$/', $key) !== 1) {
                return null;
            }
        }

        if ($timestamp === null || $signatures === []) {
            return null;
        }

        return [
            'timestamp' => $timestamp,
            'signatures' => $signatures,
        ];
    }
}
