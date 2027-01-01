<?php

declare(strict_types=1);

namespace Paymos\Flarum;

use DateTimeImmutable;
use DateTimeInterface;
use DateTimeZone;
use Paymos\Flarum\Http\HttpResponse;
use Paymos\Flarum\Http\TransportInterface;

/**
 * Zero-dependency cURL HTTP client for the Paymos Merchant API v1.
 *
 * Security & contract invariants:
 * - Strictly pinned to https://api.paymos.io (shared by Production and Sandbox keys).
 * - TLS 1.2+, strict peer/host verification, redirects disabled, bounded streaming response <= 10 MiB.
 * - Contract-aligned retries: GET/HEAD/OPTIONS on 5xx or transport errors, and GET/HEAD/OPTIONS/POST on 429
 *   with clamped Retry-After support and fresh HMAC-SHA256 re-signing on every attempt.
 * - Strict UTF-8 and type validation on all inputs without unsafe string casts.
 * - Redacts credentials in __debugInfo() and all RFC 9457 ProblemDetails error envelopes.
 */
final class Client
{
    private const MAX_RESPONSE_HEADER_LINES = 128;
    private const MAX_RESPONSE_HEADER_BYTES = 65536;
    private const MAX_INT32 = 2147483647;

    private string $apiKey;
    private string $apiSecret;
    private string $defaultProjectId;
    private string $expectedEnvironment;
    private string $baseUrl;
    private int $timeoutSeconds;
    private int $maxRetries;
    private int $baseDelayMs;
    private ?TransportInterface $transport;

    /** @var callable(): int */
    private $clock;

    /** @var callable(int): void */
    private $sleeper;

    /**
     * @param callable(): int|null $clock       Optional Unix-seconds clock for deterministic tests.
     * @param callable(int): void|null $sleeper Optional microsecond sleeper for deterministic retry tests.
     */
    public function __construct(
        ?string $apiKey = '',
        ?string $apiSecret = '',
        ?string $defaultProjectId = '',
        int $timeoutSeconds = Constants::DEFAULT_HTTP_TIMEOUT_SECONDS,
        ?string $expectedEnvironment = '',
        ?TransportInterface $transport = null,
        ?callable $clock = null,
        ?callable $sleeper = null,
        int $maxRetries = Constants::DEFAULT_MAX_RETRIES,
        int $baseDelayMs = Constants::DEFAULT_BASE_DELAY_MS,
        string $baseUrl = Constants::API_BASE_URL
    ) {
        $apiKey = $apiKey ?? '';
        $apiSecret = $apiSecret ?? '';
        $defaultProjectId = $defaultProjectId ?? '';
        $expectedEnvironment = $expectedEnvironment ?? '';

        if (!WebhookVerifier::isValidUtf8($apiKey) || preg_match('/[\x00-\x1F\x7F\s:]/', $apiKey) === 1) {
            throw PaymosException::fromCode(
                400,
                'invalid_api_key',
                'Invalid API Key',
                'Paymos API key must be valid UTF-8 and must not contain whitespace, colons, or control characters.',
                null,
                'api_key'
            );
        }
        $cleanKey = trim($apiKey);
        if ($cleanKey !== '') {
            if (Constants::isWidgetKey($cleanKey)) {
                throw PaymosException::fromCode(
                    400,
                    'widget_key_not_allowed',
                    'Invalid API Key',
                    'Widget keys (wgt_*) cannot be used with the Paymos Merchant API.',
                    null,
                    'api_key'
                );
            }
            if (!Constants::isValidApiKeyFormat($cleanKey)) {
                throw PaymosException::fromCode(
                    400,
                    'invalid_api_key',
                    'Invalid API Key',
                    'Paymos API key must start with pk_live_, pk_test_, rk_live_, or rk_test_.',
                    null,
                    'api_key'
                );
            }
        }
        if (!WebhookVerifier::isValidUtf8($apiSecret) || preg_match('/[\x00-\x1F\x7F]/', $apiSecret) === 1) {
            throw PaymosException::fromCode(
                400,
                'invalid_api_secret',
                'Invalid API Secret',
                'Paymos API secret must be valid UTF-8 and must not contain control characters.',
                null,
                'api_secret'
            );
        }
        if (!WebhookVerifier::isValidUtf8($defaultProjectId) || preg_match('/[\x00-\x1F\x7F]/', $defaultProjectId) === 1) {
            throw PaymosException::fromCode(
                400,
                'invalid_project_id',
                'Invalid Project ID',
                'Paymos project_id must be valid UTF-8 and must not contain control characters.',
                null,
                'project_id'
            );
        }

        $cleanSecret = trim($apiSecret);
        Constants::assertApiKeyMatchesEnvironment($cleanKey, $expectedEnvironment, $cleanSecret);

        $this->baseUrl = self::validateBaseUrl($baseUrl);
        $this->apiKey = $cleanKey;
        $this->apiSecret = $cleanSecret;
        $this->defaultProjectId = trim($defaultProjectId);
        $this->expectedEnvironment = strtolower(trim($expectedEnvironment));
        $this->timeoutSeconds = max(
            Constants::MIN_HTTP_TIMEOUT_SECONDS,
            min(Constants::MAX_HTTP_TIMEOUT_SECONDS, $timeoutSeconds)
        );
        $this->maxRetries = max(0, min(5, $maxRetries));
        $this->baseDelayMs = max(0, min(5000, $baseDelayMs));
        $this->transport = $transport;
        $this->clock = $clock ?? static fn(): int => time();
        $this->sleeper = $sleeper ?? static function (int $microseconds): void {
            if ($microseconds > 0) {
                usleep($microseconds);
            }
        };
    }

    /**
     * Redact sensitive API credentials in var_dump / debug output.
     *
     * @return array<string, mixed>
     */
    public function __debugInfo(): array
    {
        $classification = $this->apiKey !== '' ? Constants::classifyApiKey($this->apiKey) : null;

        return [
            'base_url' => $this->baseUrl,
            'api_key_configured' => $this->apiKey !== '',
            'api_secret' => '[REDACTED]',
            'key_role' => $classification['role'] ?? null,
            'environment' => $classification['environment'] ?? null,
            'default_project_id' => $this->defaultProjectId !== '' ? $this->defaultProjectId : null,
            'timeout_seconds' => $this->timeoutSeconds,
            'max_retries' => $this->maxRetries,
        ];
    }

    /**
     * Strictly enforce the single canonical HTTPS API host https://api.paymos.io.
     */
    public static function validateBaseUrl(string $url): string
    {
        if (!WebhookVerifier::isValidUtf8($url) || preg_match('/[\x00-\x1F\x7F\s\\\\]/', $url) === 1) {
            throw PaymosException::fromCode(
                400,
                'invalid_base_url',
                'Invalid API Base URL',
                'Paymos API base URL must not contain whitespace or control characters.'
            );
        }

        $trimmed = rtrim(trim($url), '/');
        $parsed = parse_url($trimmed);
        if (!is_array($parsed)) {
            throw PaymosException::fromCode(
                400,
                'invalid_base_url',
                'Invalid API Base URL',
                'Paymos API base URL is malformed.'
            );
        }

        $scheme = strtolower((string) ($parsed['scheme'] ?? ''));
        $host = strtolower((string) ($parsed['host'] ?? ''));
        $path = (string) ($parsed['path'] ?? '');

        if (
            $scheme !== 'https'
            || $host !== 'api.paymos.io'
            || isset($parsed['user'])
            || isset($parsed['pass'])
            || isset($parsed['port'])
            || isset($parsed['query'])
            || isset($parsed['fragment'])
            || $path !== ''
        ) {
            throw PaymosException::fromCode(
                400,
                'invalid_base_url',
                'Invalid API Base URL',
                'Paymos API requests are strictly restricted to https://api.paymos.io.'
            );
        }

        return Constants::API_BASE_URL;
    }

    public function getBaseUrl(): string
    {
        return $this->baseUrl;
    }

    public function getDefaultProjectId(): string
    {
        return $this->defaultProjectId;
    }

    public function hasCredentials(): bool
    {
        return $this->apiKey !== '' && $this->apiSecret !== '';
    }

    /**
     * @return array{role:'payment'|'payout', environment:'live'|'sandbox'}|null
     */
    public function getKeyClassification(): ?array
    {
        return $this->apiKey !== '' ? Constants::classifyApiKey($this->apiKey) : null;
    }

    /**
     * Query canonical unauthenticated Paymos server time via GET /v1/time.
     *
     * @return array<string, mixed>
     */
    public function getTime(): array
    {
        return $this->send('GET', '/v1/time', null, [], false);
    }

    /**
     * Check reachability and clock skew against GET /v1/time without reflecting any secrets.
     *
     * @return array<string, mixed>
     */
    public function testConnection(): array
    {
        $localTime = ($this->clock)();
        $timeResponse = $this->getTime();
        $serverTime = self::extractUnixTime($timeResponse);
        if ($serverTime === null) {
            throw PaymosException::fromCode(
                502,
                'invalid_time_response',
                'Bad Gateway',
                'Paymos GET /v1/time response did not contain a valid Unix timestamp.',
                '/v1/time'
            );
        }

        $classification = $this->getKeyClassification();

        return [
            'ok' => true,
            'api_base_url' => $this->baseUrl,
            'server_unix_time' => $serverTime,
            'local_unix_time' => $localTime,
            'clock_skew_seconds' => abs($localTime - $serverTime),
            'credentials_configured' => $this->hasCredentials(),
            'key_role' => $classification['role'] ?? null,
            'environment' => $classification['environment'] ?? null,
        ];
    }

    /**
     * Create a Paymos invoice via POST /v1/invoices (requires payment key pk_*).
     *
     * @param array<string, mixed> $params
     * @return array<string, mixed>
     */
    public function createInvoice(array $params): array
    {
        $this->requirePaymentKey();

        $projectIdRaw = self::optionalUtf8String(
            $params,
            'project_id',
            'invalid_project_id',
            'Invalid Project ID'
        );
        $projectId = $projectIdRaw !== null ? $projectIdRaw : $this->defaultProjectId;
        if ($projectId === '' || preg_match('/^[a-zA-Z0-9_-]{4,128}$/', $projectId) !== 1) {
            throw PaymosException::fromCode(
                400,
                'invalid_project_id',
                'Invalid Project ID',
                'A valid Paymos project_id is required to create an invoice.',
                null,
                'project_id'
            );
        }

        $amount = Constants::parsePositiveDecimal($params['amount'] ?? null);
        $currencyRaw = self::requireUtf8String(
            $params['currency'] ?? null,
            'currency',
            'unsupported_currency',
            'Unsupported Currency',
            'Invoice currency must be a valid UTF-8 string.'
        );
        $currency = strtoupper($currencyRaw);
        if (!Constants::isSupportedPricingCurrency($currency)) {
            throw PaymosException::fromCode(
                400,
                'unsupported_currency',
                'Unsupported Currency',
                'Invoice currency must be one of the 45 supported ISO 4217 fiat currencies or 5 supported Paymos crypto assets.',
                null,
                'currency'
            );
        }

        $maxDecimals = Constants::FIAT_CURRENCY_MINOR_UNITS[$currency]
            ?? Constants::ASSET_INVOICE_DECIMALS[$currency]
            ?? 2;
        if (str_contains($amount, '.')) {
            $frac = substr($amount, strpos($amount, '.') + 1);
            if ($maxDecimals === 0 || strlen($frac) > $maxDecimals) {
                throw PaymosException::fromCode(
                    400,
                    'invalid_amount_precision',
                    'Invalid Amount Precision',
                    'Invoice amount exceeds the maximum decimal places permitted for ' . $currency . '.',
                    null,
                    'amount'
                );
            }
        }

        $externalOrderId = self::requireUtf8String(
            $params['external_order_id'] ?? null,
            'external_order_id',
            'invalid_external_order_id',
            'Invalid External Order ID',
            'external_order_id is required and must be a valid UTF-8 string.'
        );
        if (
            $externalOrderId === ''
            || preg_match('/[\x00-\x1F\x7F]/', $externalOrderId) === 1
            || Constants::utf16Length($externalOrderId) > 128
            || str_starts_with($externalOrderId, 'wgt_')
        ) {
            throw PaymosException::fromCode(
                400,
                'invalid_external_order_id',
                'Invalid External Order ID',
                'external_order_id is required (1-128 UTF-16 code units, no control characters, and cannot start with "wgt_").',
                null,
                'external_order_id'
            );
        }

        $payload = [
            'project_id' => $projectId,
            'amount' => $amount,
            'currency' => $currency,
            'external_order_id' => $externalOrderId,
        ];

        $networkRaw = self::optionalUtf8String(
            $params,
            'network',
            'invalid_network',
            'Invalid Network Parameter'
        );
        if ($networkRaw !== null) {
            if ($networkRaw === '') {
                throw PaymosException::fromCode(
                    400,
                    'invalid_network',
                    'Invalid Network Parameter',
                    'network cannot be an empty string when provided.',
                    null,
                    'network'
                );
            }
            if (!Constants::isSupportedAsset($currency)) {
                throw PaymosException::fromCode(
                    400,
                    'network_not_allowed_for_fiat',
                    'Invalid Network Parameter',
                    'network may only be specified for crypto-priced invoices.',
                    null,
                    'network'
                );
            }
            $network = strtoupper($networkRaw);
            if (!Constants::isSupportedDepositPair($currency, $network)) {
                throw PaymosException::fromCode(
                    400,
                    'unsupported_network',
                    'Unsupported Deposit Network',
                    'The requested asset and deposit network pair is not supported by Paymos.',
                    null,
                    'network'
                );
            }
            $payload['network'] = $network;
        }

        $clientIdRaw = self::optionalUtf8String(
            $params,
            'client_id',
            'invalid_client_id',
            'Invalid Client ID'
        );
        if ($clientIdRaw !== null) {
            if ($clientIdRaw === '' || preg_match('/[\x00-\x1F\x7F]/', $clientIdRaw) === 1 || Constants::utf16Length($clientIdRaw) > 200) {
                throw PaymosException::fromCode(
                    400,
                    'invalid_client_id',
                    'Invalid Client ID',
                    'client_id must be 1-200 UTF-16 code units without control characters.',
                    null,
                    'client_id'
                );
            }
            $payload['client_id'] = $clientIdRaw;
        }

        if (array_key_exists('customer_fee_percent', $params) && $params['customer_fee_percent'] !== null) {
            $rawFee = $params['customer_fee_percent'];
            if (is_bool($rawFee) || (!is_int($rawFee) && !is_string($rawFee))) {
                throw PaymosException::fromCode(
                    400,
                    'invalid_customer_fee_percent',
                    'Invalid Fee Pass-Through',
                    'customer_fee_percent must be an integer between 0 and 100.',
                    null,
                    'customer_fee_percent'
                );
            }
            if (is_string($rawFee) && (!WebhookVerifier::isValidUtf8($rawFee) || preg_match('/^(?:0|[1-9][0-9]*)$/', trim($rawFee)) !== 1)) {
                throw PaymosException::fromCode(
                    400,
                    'invalid_customer_fee_percent',
                    'Invalid Fee Pass-Through',
                    'customer_fee_percent must be an integer between 0 and 100.',
                    null,
                    'customer_fee_percent'
                );
            }
            $feePercent = filter_var(
                is_string($rawFee) ? trim($rawFee) : $rawFee,
                FILTER_VALIDATE_INT,
                ['options' => ['min_range' => 0, 'max_range' => 100]]
            );
            if (!is_int($feePercent)) {
                throw PaymosException::fromCode(
                    400,
                    'invalid_customer_fee_percent',
                    'Invalid Fee Pass-Through',
                    'customer_fee_percent must be an integer between 0 and 100.',
                    null,
                    'customer_fee_percent'
                );
            }
            $payload['customer_fee_percent'] = $feePercent;
        }

        if (array_key_exists('products', $params) && $params['products'] !== null) {
            $rawProducts = $params['products'];
            if (!is_array($rawProducts) || !array_is_list($rawProducts) || $rawProducts === []) {
                throw PaymosException::fromCode(
                    400,
                    'invalid_products',
                    'Invalid Products List',
                    'Invoice products must be a non-empty list of 1 to 50 product objects.',
                    null,
                    'products'
                );
            }
            if (count($rawProducts) > 50) {
                throw PaymosException::fromCode(
                    400,
                    'too_many_products',
                    'Too Many Products',
                    'Invoice products list cannot exceed 50 items.',
                    null,
                    'products'
                );
            }

            $sanitizedProducts = [];
            foreach ($rawProducts as $item) {
                if (!is_array($item) || array_is_list($item)) {
                    throw PaymosException::fromCode(
                        400,
                        'invalid_product_item',
                        'Invalid Product Item',
                        'Each product item must be an object.',
                        null,
                        'products'
                    );
                }

                $title = self::requireUtf8String(
                    $item['title'] ?? null,
                    'products',
                    'invalid_product_title',
                    'Invalid Product Title',
                    'Each product item requires a valid UTF-8 string title.'
                );
                if (
                    $title === ''
                    || preg_match('/[\x00-\x1F\x7F]/', $title) === 1
                    || Constants::utf16Length($title) > 200
                ) {
                    throw PaymosException::fromCode(
                        400,
                        'invalid_product_title',
                        'Invalid Product Title',
                        'Each product item requires a non-empty title (1-200 UTF-16 code units, no control characters).',
                        null,
                        'products'
                    );
                }

                $rawQty = $item['quantity'] ?? null;
                if (is_bool($rawQty) || (!is_int($rawQty) && !is_string($rawQty))) {
                    throw PaymosException::fromCode(
                        400,
                        'invalid_product_quantity',
                        'Invalid Product Quantity',
                        'Each product item requires a positive 32-bit integer quantity.',
                        null,
                        'products'
                    );
                }
                if (is_string($rawQty) && (!WebhookVerifier::isValidUtf8($rawQty) || preg_match('/^[1-9][0-9]*$/', trim($rawQty)) !== 1)) {
                    throw PaymosException::fromCode(
                        400,
                        'invalid_product_quantity',
                        'Invalid Product Quantity',
                        'Each product item requires a positive 32-bit integer quantity.',
                        null,
                        'products'
                    );
                }
                $quantity = filter_var(
                    is_string($rawQty) ? trim($rawQty) : $rawQty,
                    FILTER_VALIDATE_INT,
                    ['options' => ['min_range' => 1, 'max_range' => self::MAX_INT32]]
                );
                if (!is_int($quantity)) {
                    throw PaymosException::fromCode(
                        400,
                        'invalid_product_quantity',
                        'Invalid Product Quantity',
                        'Each product item requires an integer quantity between 1 and 2147483647.',
                        null,
                        'products'
                    );
                }

                $unitAmountRaw = self::requireUtf8String(
                    $item['unit_amount'] ?? null,
                    'products',
                    'invalid_product_amount',
                    'Invalid Product Unit Amount',
                    'Each product item requires a decimal string unit_amount.'
                );
                if (preg_match('/^(?:0|[1-9][0-9]{0,19})(?:\.[0-9]{1,18})?$/', $unitAmountRaw) !== 1 || !is_finite((float) $unitAmountRaw)) {
                    throw PaymosException::fromCode(
                        400,
                        'invalid_product_amount',
                        'Invalid Product Unit Amount',
                        'Each product item requires a canonical non-negative decimal string unit_amount without leading zeros.',
                        null,
                        'products'
                    );
                }

                $cleanItem = [
                    'title' => $title,
                    'quantity' => $quantity,
                    'unit_amount' => $unitAmountRaw,
                ];

                if (array_key_exists('description', $item) && $item['description'] !== null) {
                    $desc = self::requireUtf8String(
                        $item['description'],
                        'products',
                        'invalid_product_description',
                        'Invalid Product Description',
                        'Product description must be a valid UTF-8 string.'
                    );
                    if (preg_match('/[\x00-\x1F\x7F]/', $desc) === 1 || Constants::utf16Length($desc) > 2000) {
                        throw PaymosException::fromCode(
                            400,
                            'invalid_product_description',
                            'Invalid Product Description',
                            'Product description must be at most 2000 UTF-16 code units without control characters.',
                            null,
                            'products'
                        );
                    }
                    if ($desc !== '') {
                        $cleanItem['description'] = $desc;
                    }
                }

                $sanitizedProducts[] = $cleanItem;
            }
            $payload['products'] = $sanitizedProducts;
        }

        $response = $this->send('POST', '/v1/invoices', $payload, [], true);
        self::assertValidPaymentUrl($response);

        return $response;
    }

    /**
     * List invoices via GET /v1/invoices (requires payment key pk_*).
     *
     * @param array<string, scalar|list<scalar>|null> $filters
     * @return array<string, mixed>
     */
    public function listInvoices(array $filters = []): array
    {
        $this->requirePaymentKey();

        return $this->send('GET', '/v1/invoices', null, $filters, true);
    }

    /**
     * Fetch a single invoice via GET /v1/invoices/{id} (requires payment key pk_*).
     *
     * @return array<string, mixed>
     */
    public function getInvoice(string $invoiceId): array
    {
        $this->requirePaymentKey();
        $cleanId = self::validateResourceId($invoiceId, 'invoice_id');
        $response = $this->send('GET', '/v1/invoices/' . rawurlencode($cleanId), null, [], true);
        self::assertValidPaymentUrl($response);

        return $response;
    }

    /**
     * Cancel an open invoice via POST /v1/invoices/{id}/cancel (requires payment key pk_*).
     *
     * Reason is required and validated to valid UTF-8 and 1..500 UTF-16 code units.
     *
     * @return array<string, mixed>
     */
    public function cancelInvoice(string $invoiceId, string $reason): array
    {
        $this->requirePaymentKey();
        $cleanId = self::validateResourceId($invoiceId, 'invoice_id');

        if (!WebhookVerifier::isValidUtf8($reason)) {
            throw PaymosException::fromCode(
                400,
                'invalid_cancel_reason',
                'Invalid Cancellation Reason',
                'Invoice cancellation reason must be valid UTF-8.',
                null,
                'reason'
            );
        }

        if (preg_match('/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/', $reason) === 1) {
            throw PaymosException::fromCode(
                400,
                'invalid_cancel_reason',
                'Invalid Cancellation Reason',
                'Invoice cancellation reason must not contain control characters.',
                null,
                'reason'
            );
        }

        $trimmedReason = trim($reason);
        $utf16Len = Constants::utf16Length($trimmedReason);
        if ($utf16Len < 1 || $utf16Len > 500) {
            throw PaymosException::fromCode(
                400,
                'invalid_cancel_reason',
                'Invalid Cancellation Reason',
                'Invoice cancellation reason is required and must be between 1 and 500 UTF-16 code units.',
                null,
                'reason'
            );
        }

        return $this->send(
            'POST',
            '/v1/invoices/' . rawurlencode($cleanId) . '/cancel',
            ['reason' => $trimmedReason],
            [],
            true
        );
    }

    /**
     * Confirm payment asset and deposit network via POST /v1/invoices/{id}/confirm-payment (requires pk_*).
     *
     * @return array<string, mixed>
     */
    public function confirmPayment(string $invoiceId, string $currency, string $network): array
    {
        $this->requirePaymentKey();
        $cleanId = self::validateResourceId($invoiceId, 'invoice_id');

        if (!WebhookVerifier::isValidUtf8($currency)) {
            throw PaymosException::fromCode(
                400,
                'unsupported_currency',
                'Unsupported Asset',
                'Payment asset must be a valid UTF-8 string.',
                null,
                'currency'
            );
        }
        if (!WebhookVerifier::isValidUtf8($network)) {
            throw PaymosException::fromCode(
                400,
                'unsupported_network',
                'Unsupported Deposit Pair',
                'Payment network must be a valid UTF-8 string.',
                null,
                'network'
            );
        }

        $cleanCurrency = strtoupper(trim($currency));
        $cleanNetwork = strtoupper(trim($network));

        if (!Constants::isSupportedAsset($cleanCurrency)) {
            throw PaymosException::fromCode(
                400,
                'unsupported_currency',
                'Unsupported Asset',
                'Payment asset must be one of the 5 supported Paymos assets (USDT, USDC, USD1, DAI, or gold-backed XAUT).',
                null,
                'currency'
            );
        }

        if (!Constants::isSupportedDepositPair($cleanCurrency, $cleanNetwork)) {
            throw PaymosException::fromCode(
                400,
                'unsupported_network',
                'Unsupported Deposit Pair',
                'The selected asset and deposit network combination is not supported by Paymos.',
                null,
                'network'
            );
        }

        return $this->send(
            'POST',
            '/v1/invoices/' . rawurlencode($cleanId) . '/confirm-payment',
            ['currency' => $cleanCurrency, 'network' => $cleanNetwork],
            [],
            true
        );
    }

    /**
     * Create (or idempotently fetch) a Payment Channel via POST /v1/payment-channels (requires pk_*).
     *
     * @param array<string, mixed> $params
     * @return array<string, mixed>
     */
    public function createPaymentChannel(array $params): array
    {
        $this->requirePaymentKey();

        $projectIdRaw = self::optionalUtf8String(
            $params,
            'project_id',
            'invalid_project_id',
            'Invalid Project ID'
        );
        $projectId = $projectIdRaw !== null ? $projectIdRaw : $this->defaultProjectId;
        if ($projectId === '' || preg_match('/^[a-zA-Z0-9_-]{4,128}$/', $projectId) !== 1) {
            throw PaymosException::fromCode(
                400,
                'invalid_project_id',
                'Invalid Project ID',
                'A valid Paymos project_id is required to create a payment channel.',
                '/v1/payment-channels',
                'project_id'
            );
        }

        $externalId = self::requireUtf8String(
            $params['external_id'] ?? null,
            'external_id',
            'invalid_external_id',
            'Invalid External ID',
            'Payment channel external_id must be a valid UTF-8 string.'
        );
        if (
            $externalId === ''
            || preg_match('/[\x00-\x1F\x7F]/', $externalId) === 1
            || Constants::utf16Length($externalId) > 128
        ) {
            throw PaymosException::fromCode(
                400,
                'invalid_external_id',
                'Invalid External ID',
                'Payment channel external_id is required (1-128 UTF-16 code units, no control characters).',
                '/v1/payment-channels',
                'external_id'
            );
        }

        return $this->send(
            'POST',
            '/v1/payment-channels',
            ['project_id' => $projectId, 'external_id' => $externalId],
            [],
            true
        );
    }

    /**
     * List Payment Channels via GET /v1/payment-channels (requires pk_*).
     *
     * @param array<string, scalar|list<scalar>|null> $filters
     * @return array<string, mixed>
     */
    public function listPaymentChannels(array $filters = []): array
    {
        $this->requirePaymentKey();

        return $this->send('GET', '/v1/payment-channels', null, $filters, true);
    }

    /**
     * Fetch a Payment Channel via GET /v1/payment-channels/{id} (requires pk_*).
     *
     * @return array<string, mixed>
     */
    public function getPaymentChannel(string $paymentChannelId): array
    {
        $this->requirePaymentKey();
        $cleanId = self::validateResourceId($paymentChannelId, 'payment_channel_id');

        return $this->send('GET', '/v1/payment-channels/' . rawurlencode($cleanId), null, [], true);
    }

    /**
     * Create a server-calculated invoice refund via POST /v1/refunds (requires pk_*).
     *
     * @param array<string, mixed> $params
     * @return array<string, mixed>
     */
    public function createRefund(array $params): array
    {
        $this->requirePaymentKey();

        foreach (Constants::FORBIDDEN_REFUND_FIELDS as $forbidden) {
            if (array_key_exists($forbidden, $params)) {
                throw PaymosException::fromCode(
                    400,
                    'forbidden_refund_field',
                    'Bad Request',
                    'Refund field "' . $forbidden . '" is not permitted; Paymos computes refund amount and destination server-side.',
                    '/v1/refunds',
                    $forbidden
                );
            }
        }

        $invoiceIdRaw = self::requireUtf8String(
            $params['invoice_id'] ?? null,
            'invoice_id',
            'invalid_resource_id',
            'Invalid Identifier',
            'Refund invoice_id must be a valid UTF-8 string.'
        );
        $invoiceId = self::validateResourceId($invoiceIdRaw, 'invoice_id');

        $modeRaw = self::requireUtf8String(
            $params['mode'] ?? null,
            'mode',
            'invalid_refund_mode',
            'Invalid Refund Mode',
            'Refund mode must be a valid UTF-8 string.'
        );
        $mode = strtolower($modeRaw);
        if (!in_array($mode, Constants::REFUND_MODES, true)) {
            throw PaymosException::fromCode(
                400,
                'invalid_refund_mode',
                'Invalid Refund Mode',
                'Refund mode must be "full" or "overpayment".',
                '/v1/refunds',
                'mode'
            );
        }

        $payload = [
            'invoice_id' => $invoiceId,
            'mode' => $mode,
        ];

        $extId = self::optionalUtf8String(
            $params,
            'external_order_id',
            'invalid_external_order_id',
            'Invalid External Order ID'
        );
        if ($extId !== null) {
            if ($extId === '' || preg_match('/[\x00-\x1F\x7F]/', $extId) === 1 || Constants::utf16Length($extId) > 128) {
                throw PaymosException::fromCode(
                    400,
                    'invalid_external_order_id',
                    'Invalid External Order ID',
                    'Refund external_order_id must be 1-128 UTF-16 code units without control characters.',
                    '/v1/refunds',
                    'external_order_id'
                );
            }
            $payload['external_order_id'] = $extId;
        }

        return $this->send('POST', '/v1/refunds', $payload, [], true);
    }

    /**
     * List refunds via GET /v1/refunds (requires pk_*).
     *
     * @param array<string, scalar|list<scalar>|null> $filters
     * @return array<string, mixed>
     */
    public function listRefunds(array $filters = []): array
    {
        $this->requirePaymentKey();

        return $this->send('GET', '/v1/refunds', null, $filters, true);
    }

    /**
     * Fetch a refund by withdrawal ID via GET /v1/refunds/{id} (requires pk_*).
     *
     * @return array<string, mixed>
     */
    public function getRefund(string $withdrawalId): array
    {
        $this->requirePaymentKey();
        $cleanId = self::validateResourceId($withdrawalId, 'withdrawal_id');

        return $this->send('GET', '/v1/refunds/' . rawurlencode($cleanId), null, [], true);
    }

    /**
     * Create an outbound withdrawal via POST /v1/withdrawals (requires payout key rk_*).
     *
     * Rejects deposit-only networks (NEAR, SUI) and unsupported asset-network pairs fail-closed.
     *
     * @param array<string, mixed> $params
     * @return array<string, mixed>
     */
    public function createWithdrawal(array $params): array
    {
        $this->requirePayoutKey();

        $destinationAddress = self::requireUtf8String(
            $params['destination_address'] ?? null,
            'destination_address',
            'invalid_destination_address',
            'Invalid Destination Address',
            'destination_address is required and must be a valid UTF-8 string.'
        );
        if (
            $destinationAddress === ''
            || strlen($destinationAddress) > 256
            || preg_match('/[\x00-\x1F\x7F\s]/', $destinationAddress) === 1
        ) {
            throw PaymosException::fromCode(
                400,
                'invalid_destination_address',
                'Invalid Destination Address',
                'destination_address is required and must not contain whitespace or control characters.',
                '/v1/withdrawals',
                'destination_address'
            );
        }

        $currencyRaw = self::requireUtf8String(
            $params['currency'] ?? null,
            'currency',
            'unsupported_currency',
            'Unsupported Asset',
            'Withdrawal currency must be a valid UTF-8 string.'
        );
        $currency = strtoupper($currencyRaw);
        if (!Constants::isSupportedAsset($currency)) {
            throw PaymosException::fromCode(
                400,
                'unsupported_currency',
                'Unsupported Asset',
                'Withdrawal currency must be one of the 5 supported Paymos assets.',
                '/v1/withdrawals',
                'currency'
            );
        }

        $networkRaw = self::requireUtf8String(
            $params['network'] ?? null,
            'network',
            'unsupported_withdrawal_network',
            'Unsupported Withdrawal Network',
            'Withdrawal network must be a valid UTF-8 string.'
        );
        $network = strtoupper($networkRaw);
        if (!Constants::isSupportedWithdrawalPair($currency, $network)) {
            throw PaymosException::fromCode(
                400,
                'unsupported_withdrawal_network',
                'Unsupported Withdrawal Network',
                'The selected asset and withdrawal network pair is not supported (NEAR and SUI are deposit-only).',
                '/v1/withdrawals',
                'network'
            );
        }

        $amount = Constants::parsePositiveDecimal($params['amount'] ?? null);

        $externalOrderId = self::requireUtf8String(
            $params['external_order_id'] ?? null,
            'external_order_id',
            'invalid_external_order_id',
            'Invalid External Order ID',
            'Withdrawal external_order_id must be a valid UTF-8 string.'
        );
        if (
            $externalOrderId === ''
            || preg_match('/[\x00-\x1F\x7F]/', $externalOrderId) === 1
            || Constants::utf16Length($externalOrderId) > 200
        ) {
            throw PaymosException::fromCode(
                400,
                'invalid_external_order_id',
                'Invalid External Order ID',
                'Withdrawal external_order_id is required (1-200 UTF-16 code units, no control characters).',
                '/v1/withdrawals',
                'external_order_id'
            );
        }

        return $this->send(
            'POST',
            '/v1/withdrawals',
            [
                'destination_address' => $destinationAddress,
                'network' => $network,
                'currency' => $currency,
                'amount' => $amount,
                'external_order_id' => $externalOrderId,
            ],
            [],
            true
        );
    }

    /**
     * List withdrawals via GET /v1/withdrawals (requires payout key rk_*).
     *
     * @param array<string, scalar|list<scalar>|null> $filters
     * @return array<string, mixed>
     */
    public function listWithdrawals(array $filters = []): array
    {
        $this->requirePayoutKey();

        return $this->send('GET', '/v1/withdrawals', null, $filters, true);
    }

    /**
     * Fetch a withdrawal via GET /v1/withdrawals/{id} (requires payout key rk_*).
     *
     * @return array<string, mixed>
     */
    public function getWithdrawal(string $withdrawalId): array
    {
        $this->requirePayoutKey();
        $cleanId = self::validateResourceId($withdrawalId, 'withdrawal_id');

        return $this->send('GET', '/v1/withdrawals/' . rawurlencode($cleanId), null, [], true);
    }

    /**
     * Fetch unified merchant ledger balances via GET /v1/balances (requires payout key rk_*).
     *
     * Enforces a strict top-level JSON array of {currency, available} balance objects.
     *
     * @return list<array{currency:string, available:string}>
     */
    public function getBalances(): array
    {
        $this->requirePayoutKey();
        $response = $this->send('GET', '/v1/balances', null, [], true, true);
        if (!array_is_list($response)) {
            throw PaymosException::fromCode(
                502,
                'invalid_upstream_payload',
                'Bad Gateway',
                'Paymos GET /v1/balances returned a non-array payload.',
                '/v1/balances'
            );
        }

        $validated = [];
        foreach ($response as $entry) {
            if (
                !is_array($entry)
                || array_is_list($entry)
                || !isset($entry['currency'])
                || !is_string($entry['currency'])
                || trim($entry['currency']) === ''
                || !isset($entry['available'])
                || !is_string($entry['available'])
            ) {
                throw PaymosException::fromCode(
                    502,
                    'invalid_upstream_payload',
                    'Bad Gateway',
                    'Paymos GET /v1/balances contained a malformed balance entry.',
                    '/v1/balances'
                );
            }
            $validated[] = [
                'currency' => $entry['currency'],
                'available' => $entry['available'],
            ];
        }

        return $validated;
    }

    /**
     * Sandbox only: simulate an invoice payment stage via POST /v1/sandbox/invoices/{id}/simulate-payment.
     *
     * Strictly requires a sandbox payment key (`pk_test_*`).
     *
     * @return array<string, mixed>
     */
    public function simulateSandboxPayment(string $invoiceId, string $stage = 'paid'): array
    {
        if (!$this->hasCredentials()) {
            throw PaymosException::fromCode(
                401,
                'missing_api_credentials',
                'Unauthorized',
                'Paymos sandbox payment API key (pk_test_*) and secret must be configured.'
            );
        }
        if (!Constants::isSandboxPaymentApiKey($this->apiKey)) {
            throw PaymosException::fromCode(
                403,
                'sandbox_key_required',
                'Forbidden',
                'Sandbox payment simulation strictly requires a sandbox payment key (pk_test_*).'
            );
        }

        $cleanId = self::validateResourceId($invoiceId, 'invoice_id');
        if (!WebhookVerifier::isValidUtf8($stage)) {
            throw PaymosException::fromCode(
                400,
                'invalid_simulation_stage',
                'Invalid Simulation Stage',
                'Simulation stage must be a valid UTF-8 string.',
                null,
                'stage'
            );
        }

        $cleanStage = strtolower(trim($stage));
        if (!in_array($cleanStage, Constants::INVOICE_SIMULATE_STAGES, true)) {
            throw PaymosException::fromCode(
                400,
                'invalid_simulation_stage',
                'Invalid Simulation Stage',
                'Simulation stage must be one of: paid, overpaid, underpay, cancel, paid_late.',
                null,
                'stage'
            );
        }

        return $this->send(
            'POST',
            '/v1/sandbox/invoices/' . rawurlencode($cleanId) . '/simulate-payment',
            ['stage' => $cleanStage],
            [],
            true
        );
    }

    /**
     * Build hardened cURL options for outbound HTTPS requests to https://api.paymos.io.
     *
     * @param array<string, string> $headers
     * @return array<int, mixed>
     */
    public function buildCurlOptions(string $method, string $url, array $headers, string $body): array
    {
        if (!function_exists('curl_init')) {
            throw PaymosException::fromCode(
                503,
                'curl_extension_missing',
                'Service Unavailable',
                'PHP ext-curl is required to communicate with https://api.paymos.io.'
            );
        }

        $headerLines = [];
        foreach ($headers as $name => $value) {
            $headerLines[] = $name . ': ' . $value;
        }

        $options = [
            CURLOPT_URL => $url,
            CURLOPT_CUSTOMREQUEST => $method,
            CURLOPT_HTTPHEADER => $headerLines,
            CURLOPT_RETURNTRANSFER => false,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_MAXREDIRS => 0,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_TIMEOUT => $this->timeoutSeconds,
            CURLOPT_CONNECTTIMEOUT => min(10, $this->timeoutSeconds),
        ];

        if (defined('CURLOPT_SSLVERSION') && defined('CURL_SSLVERSION_TLSv1_2')) {
            $options[CURLOPT_SSLVERSION] = CURL_SSLVERSION_TLSv1_2;
        }

        if (defined('CURLOPT_PROTOCOLS_STR')) {
            $options[CURLOPT_PROTOCOLS_STR] = 'https';
        } elseif (defined('CURLOPT_PROTOCOLS') && defined('CURLPROTO_HTTPS')) {
            $options[CURLOPT_PROTOCOLS] = CURLPROTO_HTTPS;
        }

        if (defined('CURLOPT_REDIR_PROTOCOLS_STR')) {
            $options[CURLOPT_REDIR_PROTOCOLS_STR] = 'https';
        } elseif (defined('CURLOPT_REDIR_PROTOCOLS') && defined('CURLPROTO_HTTPS')) {
            $options[CURLOPT_REDIR_PROTOCOLS] = CURLPROTO_HTTPS;
        }

        if ($body !== '') {
            $options[CURLOPT_POSTFIELDS] = $body;
        }

        return $options;
    }

    /**
     * @param array<string, mixed>|null $payload
     * @param array<string, scalar|list<scalar>|null> $queryParams
     * @return array<int|string, mixed>
     */
    private function send(
        string $method,
        string $path,
        ?array $payload,
        array $queryParams,
        bool $authenticated,
        bool $allowListResponse = false
    ): array {
        $upperMethod = strtoupper($method);
        Signer::validatePath($path);
        $query = Signer::buildCanonicalQuery($queryParams);

        $body = '';
        if ($payload !== null) {
            try {
                $body = json_encode($payload, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
            } catch (\JsonException) {
                throw PaymosException::fromCode(
                    400,
                    'invalid_request_payload',
                    'Bad Request',
                    'Request payload could not be encoded as valid UTF-8 JSON.',
                    $path
                );
            }
        }

        $baseHeaders = [
            'Accept' => 'application/json',
            'User-Agent' => Constants::userAgent(),
        ];

        if ($body !== '') {
            $baseHeaders['Content-Type'] = 'application/json; charset=utf-8';
        } elseif (in_array($upperMethod, ['POST', 'PUT', 'PATCH'], true)) {
            $baseHeaders['Content-Length'] = '0';
        }

        if ($authenticated && !$this->hasCredentials()) {
            throw PaymosException::fromCode(
                401,
                'missing_api_credentials',
                'Unauthorized',
                'Paymos API key and API secret must be configured.'
            );
        }

        $url = $this->baseUrl . $path . $query;
        $attempt = 0;
        $hasCurl = function_exists('curl_init');

        while (true) {
            $attempt++;
            $headers = $baseHeaders;
            if ($authenticated) {
                $timestamp = (string) ($this->clock)();
                $signedHeaders = Signer::buildSignedHeaders(
                    $this->apiKey,
                    $this->apiSecret,
                    $timestamp,
                    $upperMethod,
                    $path,
                    $query,
                    $body
                );
                $headers['Authorization'] = $signedHeaders['Authorization'];
                $headers['X-Request-Timestamp'] = $signedHeaders['X-Request-Timestamp'];
            }

            try {
                if ($this->transport !== null) {
                    $curlOptions = $hasCurl ? $this->buildCurlOptions($upperMethod, $url, $headers, $body) : [];
                    $response = $this->transport->send($upperMethod, $url, $headers, $body, $curlOptions);
                    if (strlen($response->body) > Constants::MAX_API_RESPONSE_BYTES) {
                        throw PaymosException::fromCode(
                            502,
                            'response_too_large',
                            'Bad Gateway',
                            'Paymos API response exceeded the 10 MiB safety limit.',
                            $path
                        );
                    }
                } else {
                    if (!$hasCurl) {
                        throw PaymosException::fromCode(
                            503,
                            'curl_extension_missing',
                            'Service Unavailable',
                            'PHP ext-curl is required to communicate with https://api.paymos.io.',
                            $path
                        );
                    }
                    $curlOptions = $this->buildCurlOptions($upperMethod, $url, $headers, $body);
                    $response = $this->executeCurl($curlOptions, $path);
                }
            } catch (PaymosException $e) {
                if (
                    $e->problem->code === 'upstream_transport_error'
                    && $attempt <= $this->maxRetries
                    && self::isIdempotentMethod($upperMethod)
                ) {
                    $this->sleepForRetry($attempt, null);
                    continue;
                }
                throw $e;
            }

            if ($this->shouldRetryResponse($upperMethod, $response->status, $attempt)) {
                $this->sleepForRetry($attempt, $response->getHeader('retry-after'));
                continue;
            }

            break;
        }

        $status = $response->status;
        $rawBody = $response->body;

        if ($status < 200 || $status >= 300) {
            throw new PaymosException(ProblemDetails::fromApiResponse($status, $rawBody, $path));
        }

        if (trim($rawBody) === '') {
            throw PaymosException::fromCode(
                502,
                'empty_upstream_response',
                'Bad Gateway',
                'Paymos API returned an empty response body.',
                $path
            );
        }

        try {
            $decodedObject = json_decode($rawBody, false, Constants::MAX_JSON_DEPTH, JSON_THROW_ON_ERROR);
            $decoded = json_decode($rawBody, true, Constants::MAX_JSON_DEPTH, JSON_THROW_ON_ERROR);
        } catch (\JsonException) {
            throw PaymosException::fromCode(
                502,
                'invalid_upstream_json',
                'Bad Gateway',
                'Paymos API returned malformed JSON or exceeded nesting limits.',
                $path
            );
        }

        if (!is_array($decoded)) {
            throw PaymosException::fromCode(
                502,
                'invalid_upstream_payload',
                'Bad Gateway',
                'Paymos API returned an unexpected non-JSON-container payload.',
                $path
            );
        }

        if ($allowListResponse) {
            if (!is_array($decodedObject)) {
                throw PaymosException::fromCode(
                    502,
                    'invalid_upstream_payload',
                    'Bad Gateway',
                    'Paymos API returned a non-array JSON payload where an array was required.',
                    $path
                );
            }
        } elseif (!($decodedObject instanceof \stdClass)) {
            throw PaymosException::fromCode(
                502,
                'invalid_upstream_payload',
                'Bad Gateway',
                'Paymos API returned an unexpected non-object JSON payload.',
                $path
            );
        }

        return $decoded;
    }

    private function shouldRetryResponse(string $method, int $status, int $attempt): bool
    {
        if ($attempt > $this->maxRetries) {
            return false;
        }

        if ($status === 429) {
            return in_array($method, ['GET', 'HEAD', 'OPTIONS', 'POST'], true);
        }

        if ($status >= 500) {
            return self::isIdempotentMethod($method);
        }

        return false;
    }

    private static function isIdempotentMethod(string $method): bool
    {
        return in_array($method, ['GET', 'HEAD', 'OPTIONS'], true);
    }

    private function sleepForRetry(int $attempt, ?string $retryAfterHeader): void
    {
        $maxMicros = Constants::MAX_RETRY_AFTER_SECONDS * 1_000_000;
        $retryAfterMicros = $this->parseRetryAfterMicroseconds($retryAfterHeader);

        if ($retryAfterMicros !== null) {
            $delay = max(0, min($maxMicros, $retryAfterMicros));
        } else {
            $expDelay = (int) ($this->baseDelayMs * 1000 * (2 ** max(0, $attempt - 1)));
            $delay = max(0, min($maxMicros, $expDelay));
        }

        ($this->sleeper)($delay);
    }

    /**
     * Strictly parse a Retry-After header (non-negative integer delta-seconds or RFC 7231 HTTP-date).
     * Rejects negative values and non-RFC date strings, returning null to fall back to exponential backoff.
     */
    private function parseRetryAfterMicroseconds(?string $header): ?int
    {
        if ($header === null) {
            return null;
        }
        $trimmed = trim($header);
        if ($trimmed === '') {
            return null;
        }

        if (preg_match('/^(?:0|[1-9][0-9]*)$/', $trimmed) === 1) {
            $seconds = filter_var($trimmed, FILTER_VALIDATE_INT, ['options' => ['min_range' => 0]]);
            if (is_int($seconds)) {
                return min(Constants::MAX_RETRY_AFTER_SECONDS, $seconds) * 1_000_000;
            }

            return null;
        }

        if (str_starts_with($trimmed, '-')) {
            return null;
        }

        $utc = new DateTimeZone('UTC');
        $formats = [
            DateTimeInterface::RFC7231,
            DateTimeInterface::RFC850,
            'D M j H:i:s Y',
        ];

        foreach ($formats as $format) {
            $parsed = DateTimeImmutable::createFromFormat('!' . $format, $trimmed, $utc);
            $errors = DateTimeImmutable::getLastErrors();
            $hasErrors = is_array($errors) && ($errors['warning_count'] > 0 || $errors['error_count'] > 0);
            if ($parsed instanceof DateTimeImmutable && !$hasErrors) {
                $delta = $parsed->getTimestamp() - ($this->clock)();
                if ($delta <= 0) {
                    return 0;
                }

                return min(Constants::MAX_RETRY_AFTER_SECONDS, $delta) * 1_000_000;
            }
        }

        return null;
    }

    /**
     * Execute an HTTPS cURL request enforcing bounded streaming response <= 10 MiB.
     *
     * @param array<int, mixed> $options
     */
    private function executeCurl(array $options, string $instancePath): HttpResponse
    {
        if (!function_exists('curl_init')) {
            throw PaymosException::fromCode(
                503,
                'curl_extension_missing',
                'Service Unavailable',
                'PHP ext-curl is required to communicate with https://api.paymos.io.',
                $instancePath
            );
        }

        $ch = curl_init();
        if ($ch === false) {
            throw PaymosException::fromCode(
                502,
                'curl_init_failed',
                'Bad Gateway',
                'Failed to initialize HTTPS cURL handle.',
                $instancePath
            );
        }

        $buffer = '';
        $bytesReceived = 0;
        $overflowed = false;
        $responseHeaders = [];
        $headerLinesCount = 0;
        $headerBytes = 0;

        $options[CURLOPT_WRITEFUNCTION] = static function ($handle, string $chunk) use (&$buffer, &$bytesReceived, &$overflowed): int {
            $chunkLen = strlen($chunk);
            if ($bytesReceived + $chunkLen > Constants::MAX_API_RESPONSE_BYTES) {
                $overflowed = true;

                return 0;
            }
            $buffer .= $chunk;
            $bytesReceived += $chunkLen;

            return $chunkLen;
        };

        $options[CURLOPT_HEADERFUNCTION] = static function ($handle, string $line) use (&$responseHeaders, &$headerLinesCount, &$headerBytes): int {
            $len = strlen($line);
            $headerLinesCount++;
            $headerBytes += $len;
            if ($headerLinesCount <= self::MAX_RESPONSE_HEADER_LINES && $headerBytes <= self::MAX_RESPONSE_HEADER_BYTES) {
                $colon = strpos($line, ':');
                if ($colon !== false) {
                    $name = strtolower(trim(substr($line, 0, $colon)));
                    $value = trim(substr($line, $colon + 1));
                    if ($name !== '') {
                        $responseHeaders[$name] = $value;
                    }
                }
            }

            return $len;
        };

        if (!curl_setopt_array($ch, $options)) {
            curl_close($ch);
            throw PaymosException::fromCode(
                502,
                'curl_setopt_failed',
                'Bad Gateway',
                'Failed to configure hardened HTTPS cURL options.',
                $instancePath
            );
        }

        $ok = curl_exec($ch);
        $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        $curlErrno = curl_errno($ch);
        curl_close($ch);

        if ($overflowed) {
            throw PaymosException::fromCode(
                502,
                'response_too_large',
                'Bad Gateway',
                'Paymos API response exceeded the 10 MiB safety limit.',
                $instancePath
            );
        }

        if ($ok === false || $curlErrno !== 0) {
            throw PaymosException::fromCode(
                502,
                'upstream_transport_error',
                'Bad Gateway',
                'HTTPS transport failure while contacting https://api.paymos.io.',
                $instancePath
            );
        }

        return new HttpResponse($status, $buffer, $responseHeaders);
    }

    private static function requireUtf8String(
        mixed $value,
        string $field,
        string $code,
        string $title,
        string $detail
    ): string {
        if (!is_string($value) || !WebhookVerifier::isValidUtf8($value)) {
            throw PaymosException::fromCode(400, $code, $title, $detail, null, $field);
        }

        return trim($value);
    }

    /**
     * @param array<string, mixed> $params
     */
    private static function optionalUtf8String(
        array $params,
        string $field,
        string $code,
        string $title
    ): ?string {
        if (!array_key_exists($field, $params) || $params[$field] === null) {
            return null;
        }
        $value = $params[$field];
        if (!is_string($value) || !WebhookVerifier::isValidUtf8($value)) {
            throw PaymosException::fromCode(
                400,
                $code,
                $title,
                $field . ' must be a valid UTF-8 string.',
                null,
                $field
            );
        }

        return trim($value);
    }

    /**
     * @param array<int|string, mixed> $response
     */
    private static function assertValidPaymentUrl(array $response): void
    {
        if (isset($response['payment_url']) && is_string($response['payment_url']) && $response['payment_url'] !== '') {
            if (!Constants::isAllowedCheckoutUrl($response['payment_url'])) {
                throw PaymosException::fromCode(
                    502,
                    'untrusted_checkout_url',
                    'Bad Gateway',
                    'Paymos API returned an untrusted payment_url host.'
                );
            }
        }
    }

    private function requirePaymentKey(): void
    {
        if (!$this->hasCredentials()) {
            throw PaymosException::fromCode(
                401,
                'missing_api_credentials',
                'Unauthorized',
                'Paymos payment API key and API secret must be configured.'
            );
        }
        if (!Constants::isPaymentApiKey($this->apiKey)) {
            throw PaymosException::fromCode(
                403,
                'invalid_api_key_scope',
                'Forbidden',
                'Invoice, payment-channel, and refund endpoints require a Paymos payment API key (pk_live_* or pk_test_*).'
            );
        }
    }

    private function requirePayoutKey(): void
    {
        if (!$this->hasCredentials()) {
            throw PaymosException::fromCode(
                401,
                'missing_api_credentials',
                'Unauthorized',
                'Paymos payout API key and API secret must be configured.'
            );
        }
        if (!Constants::isPayoutApiKey($this->apiKey)) {
            throw PaymosException::fromCode(
                403,
                'invalid_api_key_scope',
                'Forbidden',
                'Withdrawal and balance endpoints require a Paymos payout API key (rk_live_* or rk_test_*).'
            );
        }
    }

    /**
     * @param array<int|string, mixed> $response
     */
    private static function extractUnixTime(array $response): ?int
    {
        foreach (['server_time', 'unix_time', 'timestamp', 'time'] as $field) {
            $val = $response[$field] ?? null;
            if (is_int($val) && $val > 0) {
                return $val;
            }
            if (is_string($val) && ctype_digit(trim($val))) {
                $parsed = filter_var(trim($val), FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]);
                if (is_int($parsed)) {
                    return $parsed;
                }
            }
        }

        return null;
    }

    private static function validateResourceId(string $id, string $field): string
    {
        if (!WebhookVerifier::isValidUtf8($id)) {
            throw PaymosException::fromCode(
                400,
                'invalid_resource_id',
                'Invalid Identifier',
                'Resource identifier must be valid UTF-8.',
                null,
                $field
            );
        }
        $clean = trim($id);
        if (preg_match('/^[a-zA-Z0-9_-]{4,128}$/', $clean) !== 1) {
            throw PaymosException::fromCode(
                400,
                'invalid_resource_id',
                'Invalid Identifier',
                'Resource identifier must be 4-128 alphanumeric, underscore, or hyphen characters.',
                null,
                $field
            );
        }

        return $clean;
    }
}
