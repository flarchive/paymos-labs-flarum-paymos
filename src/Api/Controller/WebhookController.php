<?php

declare(strict_types=1);

namespace Paymos\Flarum\Api\Controller;

use Illuminate\Contracts\Events\Dispatcher;
use Laminas\Diactoros\Response;
use Laminas\Diactoros\Stream;
use Paymos\Flarum\Constants;
use Paymos\Flarum\Dedup\DedupStoreInterface;
use Paymos\Flarum\Event\PaymosWebhookReceived;
use Paymos\Flarum\PaymosException;
use Paymos\Flarum\ProblemDetails;
use Paymos\Flarum\WebhookVerifier;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Message\StreamInterface;
use Psr\Http\Server\RequestHandlerInterface;

/**
 * Fail-closed zero-oracle PSR-15 webhook controller for POST /api/paymos/webhook.
 *
 * Security invariants:
 * - Strictly enforces HTTP POST (405 + Allow: POST).
 * - Validates Content-Length headers and streams raw body bounded to <= 2 MiB (413).
 * - Rejects missing, empty, or duplicate X-Webhook-Signature headers with uniform 401.
 * - Zero config/secret-presence oracle: unconfigured secret produces byte-identical 401.
 * - Verifies HMAC-SHA256 before JSON parsing, then atomically claims event_id before dispatch.
 * - Enforces monotonic terminal status tracking and rolls back claim on listener exception.
 * - All errors use RFC 9457 application/problem+json; charset=utf-8 with no-store and nosniff.
 */
final class WebhookController implements RequestHandlerInterface
{
    /** @var callable(): int */
    private $clock;

    /**
     * @param callable(): int|null $clock  Optional Unix-seconds clock for deterministic tests.
     * @param string|null          $apiKey Optional configured Paymos API key override for webhook environment parity.
     */
    public function __construct(
        private readonly WebhookVerifier $verifier,
        private readonly Dispatcher $events,
        private readonly ?DedupStoreInterface $dedupStore = null,
        private readonly int $dedupTtlSeconds = 604800,
        private readonly int $maxBodyBytes = Constants::MAX_WEBHOOK_BODY_BYTES,
        ?callable $clock = null,
        private readonly ?string $apiKey = null
    ) {
        $this->clock = $clock ?? static fn(): int => time();
    }

    public function handle(ServerRequestInterface $request): ResponseInterface
    {
        if (strtoupper($request->getMethod()) !== 'POST') {
            return ProblemDetails::fromCode(
                405,
                'method_not_allowed',
                'Method Not Allowed',
                'Paymos webhook endpoint only accepts HTTP POST requests.'
            )->toResponse(['Allow' => 'POST']);
        }

        $effectiveMaxBytes = min($this->maxBodyBytes, $this->verifier->getMaxBodyBytes());

        $contentLengthError = self::validateContentLengthHeaders(
            $request->getHeader('Content-Length'),
            $effectiveMaxBytes
        );
        if ($contentLengthError !== null) {
            return $contentLengthError->toResponse();
        }

        $rawBody = self::readBoundedStream($request->getBody(), $effectiveMaxBytes);
        if ($rawBody === null) {
            return ProblemDetails::fromCode(
                413,
                'payload_too_large',
                'Payload Too Large',
                'Webhook payload exceeds maximum permitted size.'
            )->toResponse();
        }

        $now = ($this->clock)();

        try {
            $signatureHeader = WebhookVerifier::extractSignatureHeader($request->getHeaders());
            $verified = $this->verifier->verifyAndParseWithMatchedSecrets($rawBody, $signatureHeader, $now);
            $this->verifier->assertEnvironmentParity(
                $verified['payload'],
                $verified['matched_secrets'],
                $this->apiKey
            );
        } catch (PaymosException $exception) {
            return $exception->problem->toResponse();
        }

        /** @var array<string, mixed> $payload */
        $payload = $verified['payload'];
        $eventId = (string) $payload['event_id'];
        $eventType = (string) $payload['event_type'];
        $version = (int) $payload['version'];
        $occurredAt = (int) $payload['occurred_at'];
        $timestamp = $verified['timestamp'];

        $claimed = false;
        if ($this->dedupStore !== null) {
            try {
                $claimed = $this->dedupStore->claim($eventId, $this->dedupTtlSeconds);
            } catch (\Throwable) {
                return ProblemDetails::fromCode(
                    500,
                    'webhook_processing_failed',
                    'Internal Server Error',
                    'Webhook event processing failed.'
                )->toResponse();
            }

            if (!$claimed) {
                return self::jsonResponse(200, [
                    'received' => true,
                    'duplicate' => true,
                    'event_id' => $eventId,
                    'event_type' => $eventType,
                ]);
            }

            $resourceMeta = self::extractResourceTransition($eventType, $payload);
            if ($resourceMeta !== null) {
                try {
                    $allowed = $this->dedupStore->isMonotonicTransitionAllowed(
                        $resourceMeta['resource_type'],
                        $resourceMeta['resource_id'],
                        $resourceMeta['status']
                    );
                } catch (\Throwable) {
                    $this->releaseClaimSafely($eventId);

                    return ProblemDetails::fromCode(
                        500,
                        'webhook_processing_failed',
                        'Internal Server Error',
                        'Webhook event processing failed.'
                    )->toResponse();
                }

                if (!$allowed) {
                    return self::jsonResponse(200, [
                        'received' => true,
                        'duplicate' => false,
                        'stale' => true,
                        'event_id' => $eventId,
                        'event_type' => $eventType,
                    ]);
                }
            }
        }

        $event = new PaymosWebhookReceived(
            $eventId,
            $eventType,
            $version,
            $occurredAt,
            $timestamp,
            $payload,
            $rawBody
        );

        try {
            $this->events->dispatch($event);
        } catch (\Throwable) {
            if ($claimed) {
                $this->releaseClaimSafely($eventId);
            }

            return ProblemDetails::fromCode(
                500,
                'webhook_processing_failed',
                'Internal Server Error',
                'Webhook event processing failed.'
            )->toResponse();
        }

        if ($this->dedupStore !== null) {
            $resourceMeta = self::extractResourceTransition($eventType, $payload);
            if ($resourceMeta !== null) {
                try {
                    $this->dedupStore->recordTerminalStatus(
                        $resourceMeta['resource_type'],
                        $resourceMeta['resource_id'],
                        $resourceMeta['status']
                    );
                } catch (\Throwable) {
                    // Event already dispatched successfully; do not fail webhook acknowledgement.
                }
            }
        }

        return self::jsonResponse(200, [
            'received' => true,
            'duplicate' => false,
            'event_id' => $eventId,
            'event_type' => $eventType,
        ]);
    }

    private function releaseClaimSafely(string $eventId): void
    {
        if ($this->dedupStore === null) {
            return;
        }
        try {
            $this->dedupStore->release($eventId);
        } catch (\Throwable) {
            // Fail closed without leaking storage errors.
        }
    }

    /**
     * @param list<string> $values
     */
    private static function validateContentLengthHeaders(array $values, int $maxBytes): ?ProblemDetails
    {
        if ($values === []) {
            return null;
        }

        $distinctLengths = [];
        foreach ($values as $rawLength) {
            $trimmed = trim($rawLength);
            if (preg_match('/^(?:0|[1-9][0-9]*)$/', $trimmed) !== 1) {
                return ProblemDetails::fromCode(
                    400,
                    'invalid_content_length',
                    'Bad Request',
                    'Invalid Content-Length header.'
                );
            }

            $parsed = filter_var($trimmed, FILTER_VALIDATE_INT, ['options' => ['min_range' => 0]]);
            if (!is_int($parsed) || $parsed > $maxBytes) {
                return ProblemDetails::fromCode(
                    413,
                    'payload_too_large',
                    'Payload Too Large',
                    'Webhook payload exceeds maximum permitted size.'
                );
            }

            $distinctLengths[$parsed] = true;
        }

        if (count($distinctLengths) > 1) {
            return ProblemDetails::fromCode(
                400,
                'invalid_content_length',
                'Bad Request',
                'Conflicting Content-Length headers are not permitted.'
            );
        }

        return null;
    }

    /**
     * Read a PSR-7 stream bounded to $maxBytes without buffering unbounded payloads.
     */
    private static function readBoundedStream(StreamInterface $stream, int $maxBytes): ?string
    {
        if ($stream->isSeekable()) {
            $stream->rewind();
        }

        $limit = $maxBytes + 1;
        $buffer = '';
        $bytesRead = 0;

        while (!$stream->eof() && $bytesRead < $limit) {
            $chunk = $stream->read(min(8192, $limit - $bytesRead));
            if ($chunk === '') {
                break;
            }
            $buffer .= $chunk;
            $bytesRead += strlen($chunk);
        }

        return $bytesRead > $maxBytes ? null : $buffer;
    }

    /**
     * Extract resource type, resource ID, and target status for monotonic tracking.
     *
     * @param array<string, mixed> $payload
     * @return array{resource_type:string, resource_id:string, status:string}|null
     */
    private static function extractResourceTransition(string $eventType, array $payload): ?array
    {
        $data = isset($payload['data']) && is_array($payload['data']) ? $payload['data'] : [];

        if (str_starts_with($eventType, 'invoice.')) {
            $invoiceId = $data['invoice_id'] ?? null;
            if (is_string($invoiceId) && trim($invoiceId) !== '') {
                return [
                    'resource_type' => 'invoice',
                    'resource_id' => trim($invoiceId),
                    'status' => substr($eventType, strlen('invoice.')),
                ];
            }
        } elseif (str_starts_with($eventType, 'withdrawal.')) {
            $withdrawalId = $data['withdrawal_id'] ?? null;
            if (is_string($withdrawalId) && trim($withdrawalId) !== '') {
                return [
                    'resource_type' => 'withdrawal',
                    'resource_id' => trim($withdrawalId),
                    'status' => substr($eventType, strlen('withdrawal.')),
                ];
            }
        } elseif (str_starts_with($eventType, 'payment_channel.deposit.')) {
            $depositId = $data['id'] ?? $data['deposit_id'] ?? null;
            if (is_string($depositId) && trim($depositId) !== '') {
                return [
                    'resource_type' => 'payment_channel_deposit',
                    'resource_id' => trim($depositId),
                    'status' => substr($eventType, strlen('payment_channel.deposit.')),
                ];
            }
        }

        return null;
    }

    /**
     * @param array<string, mixed> $data
     */
    private static function jsonResponse(int $status, array $data): ResponseInterface
    {
        $json = json_encode(
            $data,
            JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE
        );

        $resource = fopen('php://temp', 'r+');
        if ($resource === false) {
            throw new \RuntimeException('Unable to open temporary stream for JSON response.');
        }
        fwrite($resource, $json);
        rewind($resource);

        return new Response(
            new Stream($resource),
            $status,
            [
                'Content-Type' => 'application/json; charset=utf-8',
                'X-Content-Type-Options' => 'nosniff',
                'Cache-Control' => 'no-store',
            ]
        );
    }
}
