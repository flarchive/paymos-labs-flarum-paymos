# Security Policy

## Reporting a Vulnerability

Paymos Labs takes the security of `paymos/flarum-paymos` seriously.

If you discover a security vulnerability in this Flarum extension, please report it responsibly to **security@paymos.io** rather than opening a public GitHub issue.

Please include:

- A clear description of the issue and affected files or versions
- Steps to reproduce or a minimal proof of concept
- Any suggested remediation if known

We acknowledge reports promptly and coordinate disclosure once a fix is verified and released.

## Security Design Highlights

- **Single Canonical API Origin:** Outbound Merchant API v1 requests are strictly pinned to `https://api.paymos.io` over TLS 1.2+ with peer/host verification enabled, HTTP redirects disabled, and a bounded streaming response cap of 10 MiB.
- **Zero Secret Leakage to Forum Payloads:** `extend.php` serializes only the non-sensitive `paymosEnabled` boolean to the Flarum forum payload. API keys, API secrets, and webhook signing secrets are never serialized to the frontend and are redacted in `__debugInfo()` and error envelopes.
- **Admin & Permission Enforcement:** `GET /api/paymos/status` strictly enforces `$actor->assertAdmin()`. `POST /api/paymos/invoices` enforces `$actor->assertAdmin()` or the `paymos.createInvoices` permission and keeps Flarum CSRF protection active.
- **Fail-Closed Zero-Oracle Webhook Verification:** `POST /api/paymos/webhook` (explicitly exempted via `Extend\Csrf::exemptRoute('paymos.webhook')`) enforces a bounded streaming body limit of 2 MiB (`413`), rejects duplicate `X-Webhook-Signature` headers, validates UTF-8, checks all configured rotating secrets and `v1=` signatures without short-circuiting via `hash_equals()`, enforces a 1–3600s replay window (default 300s), and emits a uniform RFC 9457 `401 invalid_webhook_signature` response with zero secret-presence or timestamp-window oracle.
- **RFC 9457 Problem Details Everywhere:** All error responses return `application/problem+json; charset=utf-8` with `Cache-Control: no-store` and `X-Content-Type-Options: nosniff`, automatic secret redaction, and zero raw exception message leaks.

For Paymos webhook verification and error code references, see [Webhook Verification](https://paymos.io/docs/webhooks/verify) and [Error Codes](https://paymos.io/docs/errors/codes).
