<?php

declare(strict_types=1);

namespace Paymos\Flarum\Api\Controller;

use Flarum\Http\RequestUtil;
use Flarum\User\Exception\PermissionDeniedException;
use Laminas\Diactoros\Response;
use Laminas\Diactoros\Stream;
use Paymos\Flarum\ClientFactoryInterface;
use Paymos\Flarum\Constants;
use Paymos\Flarum\PaymosException;
use Paymos\Flarum\ProblemDetails;
use Paymos\Flarum\WebhookVerifier;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Message\StreamInterface;
use Psr\Http\Server\RequestHandlerInterface;

/**
 * Strictly authorized PSR-15 controller for POST /api/paymos/invoices.
 *
 * Defers Client instantiation until AFTER administrator or 'paymos.createInvoices' authorization
 * succeeds, creates an invoice on https://api.paymos.io, and validates payment_url against
 * checkout.paymos.io / pay.paymos.io before returning it.
 */
final class CreateInvoiceController implements RequestHandlerInterface
{
    private const ALLOWED_REQUEST_FIELDS = [
        'amount',
        'currency',
        'external_order_id',
        'project_id',
        'network',
        'client_id',
        'customer_fee_percent',
        'products',
    ];

    public function __construct(
        private readonly ClientFactoryInterface $clientFactory
    ) {
    }

    public function handle(ServerRequestInterface $request): ResponseInterface
    {
        if (strtoupper($request->getMethod()) !== 'POST') {
            return ProblemDetails::fromCode(
                405,
                'method_not_allowed',
                'Method Not Allowed',
                'Paymos invoice creation endpoint only accepts HTTP POST requests.'
            )->toResponse(['Allow' => 'POST']);
        }

        if ($request->getAttribute('actorReference') === null) {
            return ProblemDetails::fromCode(
                403,
                'permission',
                'Forbidden',
                'Permission paymos.createInvoices or administrator access is required.'
            )->toResponse();
        }

        try {
            $actor = RequestUtil::getActor($request);
            if (!$actor->isAdmin()) {
                $actor->assertCan('paymos.createInvoices');
            }
        } catch (PermissionDeniedException) {
            return ProblemDetails::fromCode(
                403,
                'permission',
                'Forbidden',
                'Permission paymos.createInvoices or administrator access is required.'
            )->toResponse();
        } catch (\Throwable) {
            return ProblemDetails::fromCode(
                403,
                'permission',
                'Forbidden',
                'Permission paymos.createInvoices or administrator access is required.'
            )->toResponse();
        }

        $payload = self::extractRequestBody($request);
        if ($payload instanceof ProblemDetails) {
            return $payload->toResponse();
        }

        $params = [];
        foreach (self::ALLOWED_REQUEST_FIELDS as $field) {
            if (array_key_exists($field, $payload)) {
                $params[$field] = $payload[$field];
            }
        }

        try {
            $client = $this->clientFactory->create();
            $invoice = $client->createInvoice($params);
        } catch (PaymosException $exception) {
            return $exception->problem->toResponse();
        } catch (\Throwable) {
            return ProblemDetails::fromCode(
                500,
                'server',
                'Internal Server Error',
                'Failed to create Paymos invoice.'
            )->toResponse();
        }

        if (isset($invoice['payment_url']) && is_string($invoice['payment_url']) && $invoice['payment_url'] !== '') {
            if (!Constants::isAllowedCheckoutUrl($invoice['payment_url'])) {
                return ProblemDetails::fromCode(
                    502,
                    'untrusted_checkout_url',
                    'Bad Gateway',
                    'Paymos API returned an untrusted payment_url host.'
                )->toResponse();
            }
        }

        return self::jsonResponse(201, $invoice);
    }

    /**
     * @return array<string, mixed>|ProblemDetails
     */
    private static function extractRequestBody(ServerRequestInterface $request): array|ProblemDetails
    {
        $rawBody = self::readBoundedStream($request->getBody(), Constants::MAX_ADMIN_REQUEST_BODY_BYTES);
        if ($rawBody === null) {
            return ProblemDetails::fromCode(
                413,
                'payload_too_large',
                'Payload Too Large',
                'Request payload exceeds maximum permitted size.'
            );
        }

        if (trim($rawBody) === '') {
            $parsed = $request->getParsedBody();
            if (is_array($parsed) && $parsed !== [] && !array_is_list($parsed)) {
                return $parsed;
            }

            return ProblemDetails::fromCode(
                400,
                'invalid_request_body',
                'Bad Request',
                'Request body must be a non-empty JSON object.'
            );
        }

        if (!WebhookVerifier::isValidUtf8($rawBody)) {
            return ProblemDetails::fromCode(
                400,
                'invalid_request_body',
                'Bad Request',
                'Request body must be valid UTF-8.'
            );
        }

        try {
            $decodedObject = json_decode($rawBody, false, Constants::MAX_JSON_DEPTH, JSON_THROW_ON_ERROR);
            $decoded = json_decode($rawBody, true, Constants::MAX_JSON_DEPTH, JSON_THROW_ON_ERROR);
        } catch (\JsonException) {
            return ProblemDetails::fromCode(
                400,
                'invalid_request_body',
                'Bad Request',
                'Request body is not valid JSON or exceeds nesting limits.'
            );
        }

        if (!($decodedObject instanceof \stdClass) || !is_array($decoded)) {
            return ProblemDetails::fromCode(
                400,
                'invalid_request_body',
                'Bad Request',
                'Request body must be a JSON object.'
            );
        }

        return $decoded;
    }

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
