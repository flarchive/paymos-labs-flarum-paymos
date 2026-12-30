<?php

declare(strict_types=1);

namespace Paymos\Flarum;

/**
 * Canonical Paymos Merchant API v1 constants, assets, networks, asset-network matrices,
 * fiat currencies, webhook event types, and key/URL validators.
 */
final class Constants
{
    public const PACKAGE_NAME = 'paymos/flarum-paymos';
    public const VERSION = '1.0.0';

    /**
     * Single canonical API host shared by both Production (pk_live_*, rk_live_*)
     * and Sandbox (pk_test_*, rk_test_*) credentials.
     */
    public const API_BASE_URL = 'https://api.paymos.io';

    public const USER_AGENT_PREFIX = 'paymos-flarum/';

    public const PROBLEM_TYPE_BASE = 'https://paymos.io/docs/errors/codes#';

    public const DEFAULT_WEBHOOK_TOLERANCE_SECONDS = 300;
    public const MIN_WEBHOOK_TOLERANCE_SECONDS = 1;
    public const MAX_WEBHOOK_TOLERANCE_SECONDS = 3600;

    /** Maximum byte length permitted for an X-Webhook-Signature header. */
    public const MAX_WEBHOOK_HEADER_BYTES = 4096;

    /** Maximum comma-delimited segments permitted in an X-Webhook-Signature header. */
    public const MAX_WEBHOOK_HEADER_SEGMENTS = 32;

    /** Maximum v1 signatures parsed per X-Webhook-Signature header. */
    public const MAX_WEBHOOK_SIGNATURES_PER_HEADER = 10;

    /** Maximum accepted incoming webhook body size (2 MiB). */
    public const MAX_WEBHOOK_BODY_BYTES = 2097152;

    /** Maximum accepted admin invoice-creation JSON request body size (256 KiB). */
    public const MAX_ADMIN_REQUEST_BODY_BYTES = 262144;

    /** Maximum accepted outbound Paymos API response size (10 MiB). */
    public const MAX_API_RESPONSE_BYTES = 10485760;

    /** Maximum JSON nesting depth to prevent stack/CPU exhaustion. */
    public const MAX_JSON_DEPTH = 32;

    public const DEFAULT_HTTP_TIMEOUT_SECONDS = 15;
    public const MIN_HTTP_TIMEOUT_SECONDS = 5;
    public const MAX_HTTP_TIMEOUT_SECONDS = 60;

    public const DEFAULT_MAX_RETRIES = 2;
    public const DEFAULT_BASE_DELAY_MS = 150;
    public const MAX_RETRY_AFTER_SECONDS = 10;

    /**
     * Canonical hosted checkout hosts permitted for payment_url values.
     *
     * @var list<string>
     */
    public const ALLOWED_CHECKOUT_HOSTS = [
        'checkout.paymos.io',
        'pay.paymos.io',
    ];

    /**
     * Supported operating environments (both share https://api.paymos.io).
     *
     * @var list<string>
     */
    public const ENVIRONMENTS = [
        'sandbox',
        'live',
    ];

    /**
     * 4 supported stablecoins (2 invoice decimal places).
     *
     * @var list<string>
     */
    public const STABLECOIN_ASSETS = [
        'USDT',
        'USDC',
        'USD1',
        'DAI',
    ];

    /**
     * 1 supported gold-backed asset (6 invoice decimal places; separate from stablecoins).
     *
     * @var list<string>
     */
    public const GOLD_BACKED_ASSETS = [
        'XAUT',
    ];

    /**
     * All 5 supported settlement assets: 4 stablecoins (USDT, USDC, USD1, DAI) and gold-backed XAUT.
     *
     * @var list<string>
     */
    public const SUPPORTED_ASSETS = [
        'USDT',
        'USDC',
        'USD1',
        'DAI',
        'XAUT',
    ];

    /**
     * Invoice decimal precision per supported crypto asset.
     *
     * @var array<string, int>
     */
    public const ASSET_INVOICE_DECIMALS = [
        'USDT' => 2,
        'USDC' => 2,
        'USD1' => 2,
        'DAI' => 2,
        'XAUT' => 6,
    ];

    /**
     * 13 mainnet networks supported for incoming deposits.
     *
     * @var list<string>
     */
    public const DEPOSIT_NETWORKS = [
        'TRC20',
        'ERC20',
        'BEP20',
        'POLYGON',
        'ARBITRUM',
        'OPTIMISM',
        'BASE',
        'TON',
        'AVAX',
        'SOL',
        'NEAR',
        'SUI',
        'PLASMA',
    ];

    /**
     * 11 mainnet networks supported for outgoing withdrawals (NEAR and SUI are deposit-only).
     *
     * @var list<string>
     */
    public const WITHDRAWAL_NETWORKS = [
        'TRC20',
        'ERC20',
        'BEP20',
        'POLYGON',
        'ARBITRUM',
        'OPTIMISM',
        'BASE',
        'TON',
        'AVAX',
        'SOL',
        'PLASMA',
    ];

    /**
     * Deposit-only mainnet networks (cannot be used for outgoing withdrawals).
     *
     * @var list<string>
     */
    public const DEPOSIT_ONLY_NETWORKS = [
        'NEAR',
        'SUI',
    ];

    /**
     * Exact 25 supported deposit asset-network pairs (grouped by asset symbol).
     *
     * @var array<string, list<string>>
     */
    public const DEPOSIT_ASSET_NETWORK_PAIRS = [
        'USDT' => ['TRC20', 'ERC20', 'BEP20', 'POLYGON', 'ARBITRUM', 'OPTIMISM', 'TON', 'AVAX', 'SOL', 'NEAR', 'PLASMA'],
        'USDC' => ['ERC20', 'BEP20', 'POLYGON', 'ARBITRUM', 'OPTIMISM', 'BASE', 'AVAX', 'SOL', 'NEAR', 'SUI'],
        'USD1' => ['ERC20', 'SOL'],
        'DAI' => ['ERC20'],
        'XAUT' => ['ERC20'],
    ];

    /**
     * Exact 22 supported withdrawal asset-network pairs (excludes deposit-only NEAR and SUI).
     *
     * @var array<string, list<string>>
     */
    public const WITHDRAWAL_ASSET_NETWORK_PAIRS = [
        'USDT' => ['TRC20', 'ERC20', 'BEP20', 'POLYGON', 'ARBITRUM', 'OPTIMISM', 'TON', 'AVAX', 'SOL', 'PLASMA'],
        'USDC' => ['ERC20', 'BEP20', 'POLYGON', 'ARBITRUM', 'OPTIMISM', 'BASE', 'AVAX', 'SOL'],
        'USD1' => ['ERC20', 'SOL'],
        'DAI' => ['ERC20'],
        'XAUT' => ['ERC20'],
    ];

    /**
     * Exact 45 ISO 4217 fiat currencies supported by Paymos, mapped to their minor-unit precision.
     *
     * @var array<string, int>
     */
    public const FIAT_CURRENCY_MINOR_UNITS = [
        // Zero-decimal currencies (4)
        'JPY' => 0,
        'KRW' => 0,
        'VND' => 0,
        'CLP' => 0,
        // Three-decimal currencies (2)
        'BHD' => 3,
        'KWD' => 3,
        // Two-decimal currencies (39)
        'USD' => 2,
        'EUR' => 2,
        'GBP' => 2,
        'CHF' => 2,
        'CAD' => 2,
        'AUD' => 2,
        'NZD' => 2,
        'PLN' => 2,
        'CZK' => 2,
        'DKK' => 2,
        'SEK' => 2,
        'NOK' => 2,
        'HUF' => 2,
        'RUB' => 2,
        'UAH' => 2,
        'GEL' => 2,
        'CNY' => 2,
        'HKD' => 2,
        'INR' => 2,
        'IDR' => 2,
        'MYR' => 2,
        'PHP' => 2,
        'THB' => 2,
        'PKR' => 2,
        'SGD' => 2,
        'BRL' => 2,
        'MXN' => 2,
        'ARS' => 2,
        'TRY' => 2,
        'AED' => 2,
        'ILS' => 2,
        'NGN' => 2,
        'ZAR' => 2,
        'BDT' => 2,
        'BMD' => 2,
        'LKR' => 2,
        'MMK' => 2,
        'SAR' => 2,
        'TWD' => 2,
    ];

    /**
     * All 18 canonical Paymos webhook event types.
     *
     * @var list<string>
     */
    public const WEBHOOK_EVENT_TYPES = [
        // Invoice events (9)
        'invoice.awaiting_payment',
        'invoice.confirming',
        'invoice.underpaid_waiting',
        'invoice.paid',
        'invoice.paid_over',
        'invoice.underpaid',
        'invoice.expired',
        'invoice.cancelled',
        'invoice.paid_late',
        // Withdrawal events (6; invoice refunds emit withdrawal.* with data.type = "refund")
        'withdrawal.created',
        'withdrawal.processing',
        'withdrawal.completed',
        'withdrawal.failed',
        'withdrawal.cancelled',
        'withdrawal.completion_rewound',
        // Payment channel events (3)
        'payment_channel.deposit.confirming',
        'payment_channel.deposit.reorged',
        'payment_channel.deposit.confirmed',
    ];

    /**
     * Terminal invoice webhook events representing settled payments.
     *
     * @var list<string>
     */
    public const SETTLED_INVOICE_EVENT_TYPES = [
        'invoice.paid',
        'invoice.paid_over',
    ];

    /**
     * Terminal statuses per resource type for monotonic webhook status tracking.
     *
     * @var array<string, list<string>>
     */
    public const TERMINAL_STATUSES = [
        'invoice' => ['paid', 'paid_over', 'underpaid', 'expired', 'cancelled'],
        'withdrawal' => ['completed', 'failed', 'cancelled'],
        'payment_channel_deposit' => ['confirmed', 'reorged'],
    ];

    /**
     * Server-calculated refund modes accepted by POST /v1/refunds.
     *
     * @var list<string>
     */
    public const REFUND_MODES = [
        'full',
        'overpayment',
    ];

    /**
     * Refund override fields strictly rejected by POST /v1/refunds.
     *
     * @var list<string>
     */
    public const FORBIDDEN_REFUND_FIELDS = [
        'amount',
        'currency',
        'network',
        'destination_address',
        'address',
        'parts',
    ];

    /**
     * Valid sandbox invoice simulation stages for POST /v1/sandbox/invoices/{id}/simulate-payment.
     *
     * @var list<string>
     */
    public const INVOICE_SIMULATE_STAGES = [
        'paid',
        'overpaid',
        'underpay',
        'cancel',
        'paid_late',
    ];

    public static function userAgent(): string
    {
        return self::USER_AGENT_PREFIX . self::VERSION;
    }

    public static function isStablecoin(string $symbol): bool
    {
        return in_array(strtoupper(trim($symbol)), self::STABLECOIN_ASSETS, true);
    }

    public static function isGoldBackedAsset(string $symbol): bool
    {
        return in_array(strtoupper(trim($symbol)), self::GOLD_BACKED_ASSETS, true);
    }

    public static function isSupportedAsset(string $symbol): bool
    {
        return in_array(strtoupper(trim($symbol)), self::SUPPORTED_ASSETS, true);
    }

    public static function isSupportedDepositNetwork(string $network): bool
    {
        return in_array(strtoupper(trim($network)), self::DEPOSIT_NETWORKS, true);
    }

    public static function isSupportedWithdrawalNetwork(string $network): bool
    {
        return in_array(strtoupper(trim($network)), self::WITHDRAWAL_NETWORKS, true);
    }

    public static function isSupportedDepositPair(string $asset, string $network): bool
    {
        $cleanAsset = strtoupper(trim($asset));
        $cleanNetwork = strtoupper(trim($network));

        return isset(self::DEPOSIT_ASSET_NETWORK_PAIRS[$cleanAsset])
            && in_array($cleanNetwork, self::DEPOSIT_ASSET_NETWORK_PAIRS[$cleanAsset], true);
    }

    public static function isSupportedWithdrawalPair(string $asset, string $network): bool
    {
        $cleanAsset = strtoupper(trim($asset));
        $cleanNetwork = strtoupper(trim($network));

        return isset(self::WITHDRAWAL_ASSET_NETWORK_PAIRS[$cleanAsset])
            && in_array($cleanNetwork, self::WITHDRAWAL_ASSET_NETWORK_PAIRS[$cleanAsset], true);
    }

    /**
     * Return all 25 canonical deposit asset-network pairs as ['ASSET', 'NETWORK'] tuples.
     *
     * @return list<array{0:string, 1:string}>
     */
    public static function depositAssetNetworkPairs(): array
    {
        $pairs = [];
        foreach (self::DEPOSIT_ASSET_NETWORK_PAIRS as $asset => $networks) {
            foreach ($networks as $network) {
                $pairs[] = [$asset, $network];
            }
        }

        return $pairs;
    }

    /**
     * Return all 22 canonical withdrawal asset-network pairs as ['ASSET', 'NETWORK'] tuples.
     *
     * @return list<array{0:string, 1:string}>
     */
    public static function withdrawalAssetNetworkPairs(): array
    {
        $pairs = [];
        foreach (self::WITHDRAWAL_ASSET_NETWORK_PAIRS as $asset => $networks) {
            foreach ($networks as $network) {
                $pairs[] = [$asset, $network];
            }
        }

        return $pairs;
    }

    public static function isSupportedFiatCurrency(string $currency): bool
    {
        return array_key_exists(strtoupper(trim($currency)), self::FIAT_CURRENCY_MINOR_UNITS);
    }

    public static function isSupportedPricingCurrency(string $currency): bool
    {
        return self::isSupportedFiatCurrency($currency) || self::isSupportedAsset($currency);
    }

    public static function isCanonicalWebhookEventType(string $eventType): bool
    {
        return in_array(trim($eventType), self::WEBHOOK_EVENT_TYPES, true);
    }

    public static function isWidgetKey(string $apiKey): bool
    {
        return str_starts_with(trim($apiKey), 'wgt_');
    }

    public static function isValidApiKeyFormat(string $apiKey): bool
    {
        return self::classifyApiKey($apiKey) !== null;
    }

    public static function isPaymentApiKey(string $apiKey): bool
    {
        $info = self::classifyApiKey($apiKey);

        return $info !== null && $info['role'] === 'payment';
    }

    public static function isPayoutApiKey(string $apiKey): bool
    {
        $info = self::classifyApiKey($apiKey);

        return $info !== null && $info['role'] === 'payout';
    }

    public static function isSandboxPaymentApiKey(string $apiKey): bool
    {
        $info = self::classifyApiKey($apiKey);

        return $info !== null && $info['role'] === 'payment' && $info['environment'] === 'sandbox';
    }

    /**
     * Classify a Paymos Merchant API key by prefix.
     *
     * Accepts only canonical payment keys (`pk_live_*`, `pk_test_*`) and payout keys
     * (`rk_live_*`, `rk_test_*`). Rejects widget keys (`wgt_*`), control characters,
     * whitespace, colons, and unknown prefixes.
     *
     * @return array{role:'payment'|'payout', environment:'live'|'sandbox'}|null
     */
    public static function classifyApiKey(string $apiKey): ?array
    {
        if (preg_match('/[\x00-\x1F\x7F\s:]/', $apiKey) === 1) {
            return null;
        }
        if (preg_match('/^(pk|rk)_(live|test)_[A-Za-z0-9._-]{1,128}$/', $apiKey, $matches) !== 1) {
            return null;
        }

        return [
            'role' => $matches[1] === 'pk' ? 'payment' : 'payout',
            'environment' => $matches[2] === 'live' ? 'live' : 'sandbox',
        ];
    }

    /**
     * Reject live/sandbox environment mismatches between an API key, optional explicit
     * environment constraint, and optional sk_live_/sk_test_ API secret prefix.
     */
    public static function assertApiKeyMatchesEnvironment(
        string $apiKey,
        string $expectedEnvironment = '',
        string $apiSecret = ''
    ): void {
        $cleanEnv = strtolower(trim($expectedEnvironment));
        if ($cleanEnv !== '' && !in_array($cleanEnv, self::ENVIRONMENTS, true)) {
            throw PaymosException::fromCode(
                400,
                'invalid_environment',
                'Invalid Environment',
                'Paymos environment must be "live", "sandbox", or empty.',
                null,
                'environment'
            );
        }

        $cleanKey = trim($apiKey);
        if ($cleanKey === '') {
            return;
        }

        $info = self::classifyApiKey($cleanKey);
        if ($info === null) {
            throw PaymosException::fromCode(
                400,
                'invalid_api_key',
                'Invalid API Key',
                'Paymos API key must start with pk_live_, pk_test_, rk_live_, or rk_test_.',
                null,
                'api_key'
            );
        }

        if ($cleanEnv !== '' && $info['environment'] !== $cleanEnv) {
            throw PaymosException::fromCode(
                400,
                'api_key_environment_mismatch',
                'API Key Environment Mismatch',
                'Configured Paymos API key environment does not match the expected "' . $cleanEnv . '" environment.',
                null,
                'api_key'
            );
        }

        $cleanSecret = trim($apiSecret);
        if ($cleanSecret !== '') {
            if (str_starts_with($cleanSecret, 'sk_live_') && $info['environment'] !== 'live') {
                throw PaymosException::fromCode(
                    400,
                    'api_key_environment_mismatch',
                    'API Key Environment Mismatch',
                    'A live API secret (sk_live_*) cannot be paired with a sandbox API key.',
                    null,
                    'api_secret'
                );
            }
            if (str_starts_with($cleanSecret, 'sk_test_') && $info['environment'] !== 'sandbox') {
                throw PaymosException::fromCode(
                    400,
                    'api_key_environment_mismatch',
                    'API Key Environment Mismatch',
                    'A sandbox API secret (sk_test_*) cannot be paired with a live API key.',
                    null,
                    'api_secret'
                );
            }
        }
    }

    /**
     * Validate a strictly positive decimal string, int, or finite float for Paymos wire amounts.
     */
    public static function parsePositiveDecimal(mixed $value, string $field = 'amount'): string
    {
        if (is_bool($value) || $value === null) {
            throw PaymosException::fromCode(
                400,
                'invalid_amount',
                'Invalid Amount',
                'Amount must be a strictly positive decimal value.',
                null,
                $field
            );
        }

        if (is_int($value)) {
            if ($value <= 0) {
                throw PaymosException::fromCode(
                    400,
                    'invalid_amount',
                    'Invalid Amount',
                    'Amount must be strictly greater than zero.',
                    null,
                    $field
                );
            }

            return (string) $value;
        }

        if (is_float($value)) {
            if (!is_finite($value) || $value <= 0.0) {
                throw PaymosException::fromCode(
                    400,
                    'invalid_amount',
                    'Invalid Amount',
                    'Amount must be a finite strictly positive number.',
                    null,
                    $field
                );
            }
            $encoded = json_encode($value);
            if (!is_string($encoded) || str_contains($encoded, 'e') || str_contains($encoded, 'E')) {
                $raw = rtrim(rtrim(sprintf('%.18F', $value), '0'), '.');
            } else {
                $raw = $encoded;
            }
        } elseif (is_string($value)) {
            if (!WebhookVerifier::isValidUtf8($value)) {
                throw PaymosException::fromCode(
                    400,
                    'invalid_amount',
                    'Invalid Amount',
                    'Amount must be a valid UTF-8 decimal string.',
                    null,
                    $field
                );
            }
            $raw = trim($value);
        } else {
            throw PaymosException::fromCode(
                400,
                'invalid_amount',
                'Invalid Amount',
                'Amount must be a decimal string or number.',
                null,
                $field
            );
        }

        if (preg_match('/^(?:0|[1-9][0-9]{0,19})(?:\.[0-9]{1,18})?$/', $raw) !== 1) {
            throw PaymosException::fromCode(
                400,
                'invalid_amount',
                'Invalid Amount',
                'Amount must be a plain non-negative decimal string without signs or scientific notation.',
                null,
                $field
            );
        }

        $digitsOnly = str_replace('.', '', $raw);
        if (ltrim($digitsOnly, '0') === '') {
            throw PaymosException::fromCode(
                400,
                'invalid_amount',
                'Invalid Amount',
                'Amount must be strictly greater than zero.',
                null,
                $field
            );
        }

        return $raw;
    }

    /**
     * Validate a hosted Paymos checkout payment_url against checkout.paymos.io / pay.paymos.io.
     */
    public static function isAllowedCheckoutUrl(string $url): bool
    {
        $trimmed = trim($url);
        if ($trimmed === '' || strlen($trimmed) > 2048 || preg_match('/[\x00-\x1F\x7F\s\\\\]/', $trimmed) === 1) {
            return false;
        }

        $parsed = parse_url($trimmed);
        if (!is_array($parsed)) {
            return false;
        }

        if (strtolower((string) ($parsed['scheme'] ?? '')) !== 'https') {
            return false;
        }

        if (isset($parsed['user']) || isset($parsed['pass']) || isset($parsed['port'])) {
            return false;
        }

        $host = strtolower((string) ($parsed['host'] ?? ''));
        if (!in_array($host, self::ALLOWED_CHECKOUT_HOSTS, true)) {
            return false;
        }

        $path = (string) ($parsed['path'] ?? '');
        if ($path === '' || $path === '/' || !str_starts_with($path, '/')) {
            return false;
        }

        $decodedPath = $path;
        $pathStabilized = false;
        for ($pass = 0; $pass < 5; $pass++) {
            if (
                str_contains($decodedPath, '//')
                || preg_match('/[\x00-\x1F\x7F\s\\\\]/', $decodedPath) === 1
                || preg_match('#(?:^|/)\.\.?(?:/|$)#', $decodedPath) === 1
                || preg_match('/%(?:2e|2f|5c|00|0a|0d)/i', $decodedPath) === 1
            ) {
                return false;
            }
            $next = rawurldecode($decodedPath);
            if ($next === $decodedPath) {
                $pathStabilized = true;
                break;
            }
            $decodedPath = $next;
        }

        if (
            !$pathStabilized
            || str_contains($decodedPath, '//')
            || preg_match('/[\x00-\x1F\x7F\s\\\\]/', $decodedPath) === 1
            || preg_match('#(?:^|/)\.\.?(?:/|$)#', $decodedPath) === 1
            || preg_match('/%(?:2e|2f|5c|00|0a|0d)/i', $decodedPath) === 1
        ) {
            return false;
        }

        $decoded = $trimmed;
        $urlStabilized = false;
        for ($i = 0; $i < 5; $i++) {
            $lower = strtolower($decoded);
            foreach (['sk_live_', 'sk_test_', 'whsec_', 'rk_live_', 'rk_test_'] as $pat) {
                if (str_contains($lower, $pat)) {
                    return false;
                }
            }
            $next = rawurldecode($decoded);
            if ($next === $decoded) {
                $urlStabilized = true;
                break;
            }
            $decoded = $next;
        }

        if (!$urlStabilized) {
            return false;
        }

        $finalLower = strtolower($decoded);
        foreach (['sk_live_', 'sk_test_', 'whsec_', 'rk_live_', 'rk_test_'] as $pat) {
            if (str_contains($finalLower, $pat)) {
                return false;
            }
        }

        return true;
    }

    public static function safeSubstr(string $value, int $maxLength): string
    {
        if ($maxLength <= 0 || $value === '') {
            return '';
        }

        if (function_exists('mb_substr')) {
            return mb_substr($value, 0, $maxLength, 'UTF-8');
        }

        if ($maxLength <= 65535 && preg_match('/^.{0,' . $maxLength . '}/us', $value, $matches) === 1) {
            return $matches[0];
        }

        return substr($value, 0, $maxLength);
    }

    /**
     * Count UTF-16 code units (matching .NET string.Length on Paymos API validators).
     */
    public static function utf16Length(string $value): int
    {
        $characters = preg_match_all('/./us', $value);
        $surrogatePairs = preg_match_all('/[\x{10000}-\x{10FFFF}]/u', $value);
        if ($characters === false || $surrogatePairs === false) {
            return strlen($value);
        }

        return $characters + $surrogatePairs;
    }
}
