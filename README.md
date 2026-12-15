# Paymos Crypto Payments for Flarum (`paymos/flarum-paymos`)

Official Flarum `^1.8` extension for [Paymos](https://paymos.io) crypto payments — providing a zero-dependency Merchant API v1 HMAC-SHA256 client, hosted checkout invoice creation, and a fail-closed zero-oracle webhook handler that dispatches native Flarum/Illuminate events for community memberships, paid roles, sponsorships, and forum commerce.

## Highlights

- **Idiomatic Flarum 1.8 Extension (`extend.php` + Admin UI):** Registers `Extend\Frontend('admin')` (`js/dist/admin.js` settings & `paymos.createInvoices` permission panel), `Extend\Locales`, `Extend\Settings` (never exposing API keys, API secrets, or webhook secrets to the public forum payload), `Extend\Routes('api')`, `Extend\Csrf::exemptRoute('paymos.webhook')`, and `Extend\ServiceProvider` with zero extra third-party runtime dependencies beyond `flarum/core ^1.8`.
- **Single Canonical API Host:** Both Production (`pk_live_*` / `rk_live_*`) and Sandbox (`pk_test_*` / `rk_test_*`) credentials talk exclusively to `https://api.paymos.io` over TLS 1.2+ with strict peer/host verification, redirects disabled, bounded 10 MiB streaming responses, and contract-aligned retries (`GET` on 5xx/transport errors; `GET` and `POST` on 429 with clamped `Retry-After` and fresh HMAC re-signing).
- **Canonical HMAC-SHA256 Signing:** Signs `{timestamp}\n{METHOD}\n{path}\n{query}\n{body_sha256_hex_or_empty}` (empty string `""` for body-less requests), sorted RFC 3986 queries, 5-pass fixed-point path traversal rejection, and strict key/environment guardrails.
- **Fail-Closed Zero-Oracle Webhook Handler:** `POST /api/paymos/webhook` enforces a bounded streaming body limit of 2 MiB (`413`), rejects duplicate `X-Webhook-Signature` headers, validates UTF-8, verifies `X-Webhook-Signature` (`t=<unix>,v1=<64-lower-hex>`) across primary + optional rotating secondary secrets without short-circuiting via `hash_equals()`, enforces a 1–3600s replay window (default 300s), emits a uniform RFC 9457 `401 invalid_webhook_signature` response with zero secret-presence oracle, atomically claims `event_id` before dispatch (rolling back on listener failure), and tracks monotonic terminal statuses.
- **Canonical Paymos Coverage:** Custodial crypto payment processor with unified double-entry merchant balances per asset (kept separately in the Paymos ledger) — supporting **4 stablecoins** (`USDT`, `USDC`, `USD1`, `DAI`, 2 decimal places) and **gold-backed `XAUT`** (6 decimal places), across **13 mainnet deposit networks** (`TRC20`, `ERC20`, `BEP20`, `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `TON`, `AVAX`, `SOL`, `NEAR`, `SUI`, `PLASMA`) and **11 withdrawal networks** (`NEAR` and `SUI` are deposit-only) — 25 deposit pairs and 22 withdrawal pairs — plus **45 ISO 4217 fiat invoicing currencies**. Standard **1.0%** incoming processing fee (reduced down to **0.3%** on request for high-volume merchants), **0% Paymos withdrawal commission** (disclosed subsidised network fee only), and self-serve onboarding with no KYC/KYB gating Sandbox or Production at sign-up. See [Supported Currencies](https://paymos.io/docs/supported-currencies) and [Pricing](https://paymos.io/pricing).

## Requirements

- PHP `^8.1` (`8.1`, `8.2`, `8.3`, `8.4`) with `ext-curl`, `ext-hash`, and `ext-json`
- Flarum `^1.8` (`flarum/core`)

## Installation

Install via Composer in your Flarum root directory:

```bash
composer require paymos/flarum-paymos
```

Then enable **Paymos Crypto Payments** in the Flarum Administration panel (or via `php flarum extension:enable paymos-paymos`) and clear the cache:

```bash
php flarum cache:clear
```

## Configuration (Flarum Settings)

Configure the extension in the **Flarum Administration → Extensions → Paymos Crypto Payments** panel (registered via `js/dist/admin.js`) or programmatically via `SettingsRepositoryInterface` (none of the secret keys are serialized to the public forum payload):

| Setting Key | Description | Default |
|---|---|---|
| `paymos.enabled` | Exposes only the non-sensitive `paymosEnabled` boolean to the forum payload. | `false` |
| `paymos.api_key` | Payment key (`pk_live_*` / `pk_test_*`) or Payout key (`rk_live_*` / `rk_test_*`). | `""` |
| `paymos.api_secret` | HMAC-SHA256 signing secret (`sk_live_*` / `sk_test_*`). Server-side only. | `""` |
| `paymos.project_id` | Optional default Paymos project ID (e.g., `prj_1`). | `""` |
| `paymos.webhook_secret` | Primary webhook signing secret (`whsec_*`) for `X-Webhook-Signature`. | `""` |
| `paymos.secondary_webhook_secret` | Optional rotating previous webhook secret accepted alongside primary. | `""` |
| `paymos.webhook_tolerance` | Replay-skew tolerance window in seconds (`1`–`3600`). | `300` |
| `paymos.http_timeout` | Outbound HTTPS timeout to `https://api.paymos.io` in seconds (`5`–`60`). | `15` |

> **API Key Roles:** Payment keys (`pk_live_*` / `pk_test_*`) access invoices, payment channels, refunds, and sandbox payment simulation (`pk_test_*` only). Payout keys (`rk_live_*` / `rk_test_*`) access withdrawals and unified balances. Widget keys (`wgt_*`) are rejected for Merchant API HMAC signing.

## Registered API Endpoints

| Method & Path | Route Name | Access Control & CSRF | Purpose |
|---|---|---|---|
| `POST /api/paymos/webhook` | `paymos.webhook` | Public stateless HMAC-SHA256 (`X-Webhook-Signature`); CSRF-exempt via `Extend\Csrf` | Verifies webhook signature, deduplicates atomically, tracks monotonic terminal states, and dispatches `PaymosWebhookReceived`. |
| `GET /api/paymos/status` | `paymos.status` | Strictly admin-only (`$actor->assertAdmin()`) | Probes `GET /v1/time` on `https://api.paymos.io` and reports connectivity, clock skew, and non-sensitive configuration status. |
| `POST /api/paymos/invoices` | `paymos.invoices.create` | Strictly admin-only or `paymos.createInvoices` permission; Flarum CSRF protected | Creates an invoice via `POST /v1/invoices` and validates `payment_url` against `checkout.paymos.io` / `pay.paymos.io`. |

All error responses from every endpoint conform strictly to **RFC 9457 Problem Details** (`application/problem+json; charset=utf-8`, `type: https://paymos.io/docs/errors/codes#<code>`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`).

## Usage

### 1. Listen for Verified Paymos Webhooks in Another Flarum Extension

Point your Paymos project webhook URL to `https://your-forum.example/api/paymos/webhook`, then subscribe to `Paymos\Flarum\Event\PaymosWebhookReceived` in your extension's `extend.php`:

```php
<?php

declare(strict_types=1);

use Flarum\Extend;
use Paymos\Flarum\Client;
use Paymos\Flarum\Event\PaymosWebhookReceived;

return [
    (new Extend\Event())
        ->listen(PaymosWebhookReceived::class, function (PaymosWebhookReceived $event): void {
            if (!$event->isSettledInvoice()) {
                return;
            }

            $invoiceId = $event->getInvoiceId();
            if ($invoiceId === null) {
                return;
            }

            // Re-fetch authoritative invoice status from https://api.paymos.io before granting forum perks
            $client = resolve(Client::class);
            $invoice = $client->getInvoice($invoiceId);

            // Grant group membership or role idempotently using $invoice['order']['external_id']
        }),
];
```

### 2. Create Invoices, Payment Channels, Refunds, or Query Balances

Inject `Paymos\Flarum\Client` from Flarum's IoC container:

```php
<?php

declare(strict_types=1);

use Paymos\Flarum\Client;

// Create a hosted checkout invoice (validated against checkout.paymos.io / pay.paymos.io)
$invoice = $paymosClient->createInvoice([
    'amount' => '19.00',
    'currency' => 'USD',
    'external_order_id' => 'flarum-supporter-42',
    'products' => [
        [
            'title' => 'Supporter Badge (Annual)',
            'quantity' => 1,
            'unit_amount' => '19.00',
        ],
    ],
]);

$checkoutUrl = $invoice['payment_url'];

// Confirm payment asset/network for Host-to-Host checkout
$confirmed = $paymosClient->confirmPayment($invoice['invoice_id'], 'USDT', 'TON');

// Cancel an open invoice (requires 1..500 UTF-16 code units reason)
$cancelled = $paymosClient->cancelInvoice($invoice['invoice_id'], 'Member cancelled upgrade');

// Create a permanent Payment Channel deposit address per member
$channel = $paymosClient->createPaymentChannel([
    'external_id' => 'member-42',
]);

// Create a server-calculated refund (full or overpayment)
$refund = $paymosClient->createRefund([
    'invoice_id' => $invoice['invoice_id'],
    'mode' => 'full',
    'external_order_id' => 'refund-42',
]);

// Sandbox testing with pk_test_* key
$simulated = $paymosClient->simulateSandboxPayment($invoice['invoice_id'], 'paid');
```

## Testing

The package ships a self-contained PHPUnit 10 test suite covering all **20/20** canonical signing and webhook conformance vectors, RFC 9457 error contracts, bounded streaming body rejection, zero-oracle verification, atomic deduplication rollback, monotonic terminal status protection, retry/re-signing behavior, and real Flarum 1.8 extender and CSRF middleware verification:

```bash
composer validate --strict
vendor/bin/phpunit
```

## Documentation & Resources

- [Paymos Platform Overview](https://paymos.io/docs/overview)
- [Paymos Server SDKs & HMAC Signing](https://paymos.io/docs/server-sdks)
- [Paymos Webhooks Guide](https://paymos.io/docs/webhooks)
- [Webhook Signature Verification](https://paymos.io/docs/webhooks/verify)
- [Supported Currencies & Networks](https://paymos.io/docs/supported-currencies)
- [Sandbox & Testing Guide](https://paymos.io/docs/testing)
- [Paymos Remote MCP Integration](https://paymos.io/docs/mcp)
- [RFC 9457 Error Codes](https://paymos.io/docs/errors/codes)
- [Paymos Pricing](https://paymos.io/pricing)
- [Terms of Service](https://paymos.io/terms)
- [Privacy Policy](https://paymos.io/privacy)

## Security & License

Report security vulnerabilities privately to **security@paymos.io** (see [SECURITY.md](SECURITY.md)).
Released under the [MIT License](LICENSE).
