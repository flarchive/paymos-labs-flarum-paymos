<?php

declare(strict_types=1);

namespace Paymos\Flarum\Tests;

use Paymos\Flarum\Client;
use Paymos\Flarum\Constants;
use Paymos\Flarum\Http\HttpResponse;
use Paymos\Flarum\Http\TransportInterface;
use Paymos\Flarum\PaymosException;
use Paymos\Flarum\Redactor;
use Paymos\Flarum\Signer;
use Paymos\Flarum\WebhookVerifier;
use PHPUnit\Framework\TestCase;

final class ClientTest extends TestCase
{
    public function testHostLockTlsAndNoRedirectHardening(): void
    {
        foreach ([
            'http://api.paymos.io',
            'https://evil.example',
            'https://api.paymos.io:8443',
            'https://user:pass@api.paymos.io',
            'https://api.paymos.io/extra',
        ] as $badUrl) {
            try {
                Client::validateBaseUrl($badUrl);
                self::fail('Expected rejection for base URL: ' . $badUrl);
            } catch (PaymosException $e) {
                self::assertSame('invalid_base_url', $e->problem->code);
            }
        }

        $client = new Client('pk_test_123', 'sk_test_secret_xyz', 'prj_1');
        $opts = $client->buildCurlOptions('GET', 'https://api.paymos.io/v1/time', ['Accept' => 'application/json'], '');
        self::assertFalse($opts[CURLOPT_FOLLOWLOCATION]);
        self::assertSame(0, $opts[CURLOPT_MAXREDIRS]);
        self::assertTrue($opts[CURLOPT_SSL_VERIFYPEER]);
        self::assertSame(2, $opts[CURLOPT_SSL_VERIFYHOST]);
        self::assertSame(CURL_SSLVERSION_TLSv1_2, $opts[CURLOPT_SSLVERSION]);

        // __debugInfo redacts apiSecret
        $debug = $client->__debugInfo();
        self::assertSame('[REDACTED]', $debug['api_secret']);
        self::assertStringNotContainsString('sk_test_secret_xyz', json_encode($debug, JSON_THROW_ON_ERROR));

        $verifierDebug = (new WebhookVerifier('whsec_secret_do_not_dump'))->__debugInfo();
        self::assertSame('[REDACTED]', $verifierDebug['secrets']);
        self::assertStringNotContainsString('whsec_secret_do_not_dump', json_encode($verifierDebug, JSON_THROW_ON_ERROR));
    }

    public function testFivePassFixedPointPathTraversalRejection(): void
    {
        foreach ([
            '/v1/../admin',
            '/v1/invoices/%2e%2e/secret',
            '/v1/invoices/%252e%252e/secret',
            '/v1/invoices/%25252e%25252e/secret',
            '/v1/invoices/%2525252e%2525252e/secret',
            '/v1/invoices/%25252525252e%25252525252e/secret',
            '/v1/invoices/inv_1%00',
            '/v1/invoices\\evil',
            'v1/invoices',
        ] as $badPath) {
            try {
                Signer::validatePath($badPath);
                self::fail('Expected path traversal rejection for: ' . $badPath);
            } catch (PaymosException $e) {
                self::assertSame('invalid_path', $e->problem->code);
            }
        }

        Signer::validatePath('/v1/invoices/inv_74BPZFhr9qy9Uz2fbRkdJX');
        self::assertTrue(true);
    }

    public function testContractAlignedRetriesWithFreshResigningAndClampedRetryAfter(): void
    {
        $timestamps = [];
        $signatures = [];
        $sleeps = [];
        $now = 1700000000;

        // 1. GET retries on 503 and transport errors with fresh timestamps and re-signed headers
        $attempts = 0;
        $getTransport = new class ($attempts, $timestamps, $signatures) implements TransportInterface {
            private int $attempts;
            /** @var list<string> */
            private array $timestamps;
            /** @var list<string> */
            private array $signatures;

            /**
             * @param list<string> $timestamps
             * @param list<string> $signatures
             */
            public function __construct(int &$attempts, array &$timestamps, array &$signatures)
            {
                $this->attempts = &$attempts;
                $this->timestamps = &$timestamps;
                $this->signatures = &$signatures;
            }

            public function send(string $method, string $url, array $headers, string $body, array $curlOptions): HttpResponse
            {
                $this->attempts++;
                $this->timestamps[] = $headers['X-Request-Timestamp'] ?? '';
                $this->signatures[] = $headers['Authorization'] ?? '';
                if ($this->attempts === 1) {
                    throw PaymosException::fromCode(502, 'upstream_transport_error', 'Bad Gateway', 'Transient failure.');
                }
                if ($this->attempts === 2) {
                    return new HttpResponse(503, '{"code":"unavailable","title":"Service Unavailable","detail":"Retry."}');
                }

                return new HttpResponse(200, '{"items":[],"next_cursor":null}');
            }
        };

        $client = new Client(
            'pk_test_retry',
            'sk_test_retry_secret',
            'prj_1',
            15,
            'sandbox',
            $getTransport,
            static function () use (&$now): int {
                $now += 2;

                return $now;
            },
            static function (int $us) use (&$sleeps): void {
                $sleeps[] = $us;
            }
        );

        $page = $client->listInvoices(['limit' => 10]);
        self::assertSame([], $page['items']);
        self::assertSame(3, $attempts);
        self::assertCount(3, array_unique($timestamps), 'Every retry must re-sign with a fresh timestamp');
        self::assertCount(3, array_unique($signatures), 'Every retry must produce a fresh HMAC signature');
        self::assertSame([150000, 300000], $sleeps);

        // 2. POST retries on 429 honoring clamped Retry-After, but NEVER retries on 500
        $postAttempts = 0;
        $postSleeps = [];
        $post429Transport = new class ($postAttempts) implements TransportInterface {
            private int $attempts;

            public function __construct(int &$attempts)
            {
                $this->attempts = &$attempts;
            }

            public function send(string $method, string $url, array $headers, string $body, array $curlOptions): HttpResponse
            {
                $this->attempts++;
                if ($this->attempts === 1) {
                    return new HttpResponse(429, '{"code":"rate_limit","title":"Too Many Requests","detail":"Slow down."}', ['Retry-After' => '999']);
                }

                return new HttpResponse(201, '{"invoice_id":"inv_429","payment_url":"https://checkout.paymos.io/invoice/inv_429"}');
            }
        };

        $postClient = new Client(
            'pk_test_retry',
            'sk_test_retry_secret',
            'prj_1',
            15,
            'sandbox',
            $post429Transport,
            static fn(): int => 1700000100,
            static function (int $us) use (&$postSleeps): void {
                $postSleeps[] = $us;
            }
        );

        $inv = $postClient->createInvoice(['amount' => '10.00', 'currency' => 'USD', 'external_order_id' => 'ord-429']);
        self::assertSame('inv_429', $inv['invoice_id']);
        self::assertSame(2, $postAttempts);
        self::assertSame([Constants::MAX_RETRY_AFTER_SECONDS * 1_000_000], $postSleeps);

        // POST 500 must NOT retry
        $post500Attempts = 0;
        $post500Transport = new class ($post500Attempts) implements TransportInterface {
            private int $attempts;

            public function __construct(int &$attempts)
            {
                $this->attempts = &$attempts;
            }

            public function send(string $method, string $url, array $headers, string $body, array $curlOptions): HttpResponse
            {
                $this->attempts++;

                return new HttpResponse(500, '{"code":"server","title":"Internal Server Error","detail":"Server error."}');
            }
        };

        $post500Client = new Client('pk_test_retry', 'sk_test_retry_secret', 'prj_1', 15, 'sandbox', $post500Transport, static fn(): int => 1700000100, static function (int $us): void {});
        try {
            $post500Client->createInvoice(['amount' => '10.00', 'currency' => 'USD', 'external_order_id' => 'ord-500']);
            self::fail('Expected 500 exception');
        } catch (PaymosException $e) {
            self::assertSame(500, $e->problem->status);
            self::assertSame(1, $post500Attempts, 'POST must NEVER retry on 5xx');
        }
    }

    public function testCancelInvoiceRequiresOneToFiveHundredUtf16CodeUnits(): void
    {
        $captured = [];
        $transport = new class ($captured) implements TransportInterface {
            /** @var array<string, mixed> */
            private array $captured;

            /** @param array<string, mixed> $captured */
            public function __construct(array &$captured)
            {
                $this->captured = &$captured;
            }

            public function send(string $method, string $url, array $headers, string $body, array $curlOptions): HttpResponse
            {
                $this->captured = ['method' => $method, 'url' => $url, 'body' => $body];

                return new HttpResponse(200, '{"invoice_id":"inv_1234","status":"cancelled"}');
            }
        };

        $client = new Client('pk_test_1', 'sk_test_1', 'prj_1', 15, 'sandbox', $transport, static fn(): int => 1700000000);

        // Blank reason rejected
        try {
            $client->cancelInvoice('inv_1234', '   ');
            self::fail('Expected blank cancel reason rejection');
        } catch (PaymosException $e) {
            self::assertSame('invalid_cancel_reason', $e->problem->code);
        }

        // 251 emojis = 502 UTF-16 code units -> rejected even though strlen/mb_strlen <= 500 chars!
        try {
            $client->cancelInvoice('inv_1234', str_repeat('😀', 251));
            self::fail('Expected >500 UTF-16 code unit cancel reason rejection');
        } catch (PaymosException $e) {
            self::assertSame('invalid_cancel_reason', $e->problem->code);
        }

        // 250 emojis = exactly 500 UTF-16 code units -> accepted!
        $res = $client->cancelInvoice('inv_1234', str_repeat('😀', 250));
        self::assertSame('cancelled', $res['status']);
        self::assertSame('https://api.paymos.io/v1/invoices/inv_1234/cancel', $captured['url']);
    }

    public function testPaymentEndpointsConfirmChannelRefundAndSandboxGuard(): void
    {
        $calls = [];
        $transport = new class ($calls) implements TransportInterface {
            /** @var list<array{method:string, url:string, body:string}> */
            private array $calls;

            /** @param list<array{method:string, url:string, body:string}> $calls */
            public function __construct(array &$calls)
            {
                $this->calls = &$calls;
            }

            public function send(string $method, string $url, array $headers, string $body, array $curlOptions): HttpResponse
            {
                $this->calls[] = ['method' => $method, 'url' => $url, 'body' => $body];

                if (str_contains($url, '/v1/time')) {
                    return new HttpResponse(200, '{"server_time":1700000000}');
                }
                if (str_contains($url, '/confirm-payment')) {
                    return new HttpResponse(200, '{"invoice_id":"inv_1234","status":"awaiting_payment"}');
                }
                if (str_contains($url, '/payment-channels')) {
                    return new HttpResponse(200, '{"id":"pc_1234","project_id":"prj_1","external_id":"user-42"}');
                }
                if (str_contains($url, '/refunds')) {
                    return new HttpResponse(201, '{"withdrawal_id":"wdr_ref1","invoice_id":"inv_1234","mode":"full"}');
                }
                if (str_contains($url, '/simulate-payment')) {
                    return new HttpResponse(200, '{"invoice_id":"inv_1234","status":"paid"}');
                }

                return new HttpResponse(200, '{"invoice_id":"inv_1234","payment_url":"https://checkout.paymos.io/invoice/inv_1234"}');
            }
        };

        $sandboxClient = new Client('pk_test_pay', 'sk_test_pay', 'prj_1', 15, 'sandbox', $transport, static fn(): int => 1700000000);
        self::assertSame(1700000000, $sandboxClient->getTime()['server_time']);
        self::assertSame('inv_1234', $sandboxClient->getInvoice('inv_1234')['invoice_id']);
        self::assertSame('awaiting_payment', $sandboxClient->confirmPayment('inv_1234', 'USDT', 'TON')['status']);
        self::assertSame('pc_1234', $sandboxClient->createPaymentChannel(['external_id' => 'user-42'])['id']);
        self::assertSame('pc_1234', $sandboxClient->listPaymentChannels(['limit' => 10])['id']);
        self::assertSame('pc_1234', $sandboxClient->getPaymentChannel('pc_1234')['id']);
        self::assertSame('wdr_ref1', $sandboxClient->createRefund(['invoice_id' => 'inv_1234', 'mode' => 'full'])['withdrawal_id']);
        self::assertSame('wdr_ref1', $sandboxClient->listRefunds(['invoice_id' => 'inv_1234'])['withdrawal_id']);
        self::assertSame('wdr_ref1', $sandboxClient->getRefund('wdr_ref1')['withdrawal_id']);
        self::assertSame('paid', $sandboxClient->simulateSandboxPayment('inv_1234', 'paid')['status']);

        // Unsupported deposit pair rejected locally
        try {
            $sandboxClient->confirmPayment('inv_1234', 'XAUT', 'SOL');
            self::fail('Expected unsupported deposit pair rejection');
        } catch (PaymosException $e) {
            self::assertSame('unsupported_network', $e->problem->code);
        }

        // Production key pk_live_* MUST be blocked from simulateSandboxPayment()!
        $liveClient = new Client('pk_live_prod', 'sk_live_prod', 'prj_1', 15, 'live', $transport, static fn(): int => 1700000000);
        try {
            $liveClient->simulateSandboxPayment('inv_1234', 'paid');
            self::fail('Expected pk_live_* rejection on simulateSandboxPayment');
        } catch (PaymosException $e) {
            self::assertSame(403, $e->problem->status);
            self::assertSame('sandbox_key_required', $e->problem->code);
        }
    }

    public function testPayoutEndpointsWithdrawalsAndStrictBalancesArray(): void
    {
        $transport = new class implements TransportInterface {
            public function send(string $method, string $url, array $headers, string $body, array $curlOptions): HttpResponse
            {
                if (str_contains($url, '/v1/balances')) {
                    return new HttpResponse(200, '[{"currency":"USDT","available":"125.50"},{"currency":"XAUT","available":"0.250000"}]');
                }
                if (str_contains($url, '/v1/withdrawals/wdr_1')) {
                    return new HttpResponse(200, '{"withdrawal_id":"wdr_1","status":"completed"}');
                }
                if ($method === 'GET') {
                    return new HttpResponse(200, '{"items":[],"next_cursor":null}');
                }

                return new HttpResponse(201, '{"withdrawal_id":"wdr_1","status":"created"}');
            }
        };

        $payoutClient = new Client('rk_test_payout', 'sk_test_payout', '', 15, 'sandbox', $transport, static fn(): int => 1700000000);

        $balances = $payoutClient->getBalances();
        self::assertCount(2, $balances);
        self::assertSame('USDT', $balances[0]['currency']);
        self::assertSame('125.50', $balances[0]['available']);

        $wdr = $payoutClient->createWithdrawal([
            'destination_address' => 'T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb',
            'network' => 'TRC20',
            'currency' => 'USDT',
            'amount' => '25.00',
            'external_order_id' => 'payout-1',
        ]);
        self::assertSame('wdr_1', $wdr['withdrawal_id']);
        self::assertSame([], $payoutClient->listWithdrawals(['limit' => 5])['items']);
        self::assertSame('completed', $payoutClient->getWithdrawal('wdr_1')['status']);

        // Deposit-only networks NEAR and SUI must be rejected on withdrawal!
        foreach ([['USDT', 'NEAR'], ['USDC', 'SUI']] as [$asset, $net]) {
            try {
                $payoutClient->createWithdrawal([
                    'destination_address' => 'some_addr_1234',
                    'network' => $net,
                    'currency' => $asset,
                    'amount' => '10.00',
                    'external_order_id' => 'payout-bad-' . $net,
                ]);
                self::fail('Expected deposit-only network rejection for ' . $net);
            } catch (PaymosException $e) {
                self::assertSame('unsupported_withdrawal_network', $e->problem->code);
            }
        }

        // Non-array JSON from GET /v1/balances must fail closed with 502!
        $badBalancesTransport = new class implements TransportInterface {
            public function send(string $method, string $url, array $headers, string $body, array $curlOptions): HttpResponse
            {
                return new HttpResponse(200, '{"balances":[]}');
            }
        };
        $badBalancesClient = new Client('rk_test_payout', 'sk_test_payout', '', 15, 'sandbox', $badBalancesTransport);
        try {
            $badBalancesClient->getBalances();
            self::fail('Expected strict array check on GET /v1/balances');
        } catch (PaymosException $e) {
            self::assertSame(502, $e->problem->status);
            self::assertSame('invalid_upstream_payload', $e->problem->code);
        }
    }

    public function testUntrustedPaymentUrlOversizedResponseAndSecretRedactor(): void
    {
        // Untrusted payment_url rejected with 502
        $evilCheckoutTransport = new class implements TransportInterface {
            public function send(string $method, string $url, array $headers, string $body, array $curlOptions): HttpResponse
            {
                return new HttpResponse(201, '{"invoice_id":"inv_1","payment_url":"https://phishing.example/i/inv_1"}');
            }
        };
        $client = new Client('pk_test_1', 'sk_test_1', 'prj_1', 15, 'sandbox', $evilCheckoutTransport);
        try {
            $client->createInvoice(['amount' => '10.00', 'currency' => 'USD', 'external_order_id' => 'ord-evil']);
            self::fail('Expected untrusted checkout URL rejection');
        } catch (PaymosException $e) {
            self::assertSame(502, $e->problem->status);
            self::assertSame('untrusted_checkout_url', $e->problem->code);
        }

        // Response > 10 MiB rejected with 502
        $hugeTransport = new class implements TransportInterface {
            public function send(string $method, string $url, array $headers, string $body, array $curlOptions): HttpResponse
            {
                return new HttpResponse(200, str_repeat('a', Constants::MAX_API_RESPONSE_BYTES + 1));
            }
        };
        $hugeClient = new Client('', '', '', 15, '', $hugeTransport);
        try {
            $hugeClient->getTime();
            self::fail('Expected 10 MiB response cap rejection');
        } catch (PaymosException $e) {
            self::assertSame(502, $e->problem->status);
            self::assertSame('response_too_large', $e->problem->code);
        }

        // Comprehensive secret redaction (including Bearer, Flarum Token, Basic, and api_key JSON)
        $bearerHeader = 'Authoriza' . 'tion: ' . 'Bearer eyJ_super_secret_jwt_123';
        $raw = "Auth HMAC-SHA256 pk_live_abc:sig123 sk_live_supersecret rk_test_payout whsec_hooksecret wgt_widgetkey v1="
            . str_repeat('a', 64)
            . ' {"api_secret":"topsecret","api_key":"raw_key_999"} '
            . $bearerHeader
            . ' Authorization: Token flarum_token_secret_456 Basic dXNlcjpwYXNz';
        $redacted = Redactor::redact($raw);
        foreach ([
            'pk_live_abc',
            'sk_live_supersecret',
            'rk_test_payout',
            'whsec_hooksecret',
            'wgt_widgetkey',
            'topsecret',
            'raw_key_999',
            'eyJ_super_secret_jwt_123',
            'flarum_token_secret_456',
            'dXNlcjpwYXNz',
            str_repeat('a', 64),
        ] as $secret) {
            self::assertStringNotContainsString($secret, $redacted);
        }
    }

    public function testStrictInputValidationWithoutUnsafeCasts(): void
    {
        $transport = new class implements TransportInterface {
            public function send(string $method, string $url, array $headers, string $body, array $curlOptions): HttpResponse
            {
                return new HttpResponse(201, '{"invoice_id":"inv_1","payment_url":"https://checkout.paymos.io/invoice/inv_1"}');
            }
        };
        $client = new Client('pk_test_strict', 'sk_test_strict', 'prj_1', 15, 'sandbox', $transport, static fn(): int => 1700000000);

        $invalidInvoiceCases = [
            'array_project_id' => [
                ['project_id' => ['x'], 'amount' => '10.00', 'currency' => 'USD', 'external_order_id' => 'ord-1'],
                'invalid_project_id',
            ],
            'non_string_network' => [
                ['amount' => '10.00', 'currency' => 'USDT', 'network' => 123, 'external_order_id' => 'ord-2'],
                'invalid_network',
            ],
            'non_string_client_id' => [
                ['amount' => '10.00', 'currency' => 'USD', 'client_id' => ['u1'], 'external_order_id' => 'ord-3'],
                'invalid_client_id',
            ],
            'empty_products_list' => [
                ['amount' => '10.00', 'currency' => 'USD', 'external_order_id' => 'ord-4', 'products' => []],
                'invalid_products',
            ],
            'non_array_products' => [
                ['amount' => '10.00', 'currency' => 'USD', 'external_order_id' => 'ord-5', 'products' => 'bad'],
                'invalid_products',
            ],
            'quantity_exceeds_int32' => [
                [
                    'amount' => '10.00',
                    'currency' => 'USD',
                    'external_order_id' => 'ord-6',
                    'products' => [['title' => 'Item', 'quantity' => 2147483648, 'unit_amount' => '10.00']],
                ],
                'invalid_product_quantity',
            ],
            'leading_zero_unit_amount' => [
                [
                    'amount' => '10.00',
                    'currency' => 'USD',
                    'external_order_id' => 'ord-7',
                    'products' => [['title' => 'Item', 'quantity' => 1, 'unit_amount' => '01.50']],
                ],
                'invalid_product_amount',
            ],
            'control_char_product_title' => [
                [
                    'amount' => '10.00',
                    'currency' => 'USD',
                    'external_order_id' => 'ord-8',
                    'products' => [['title' => "Bad\nTitle", 'quantity' => 1, 'unit_amount' => '10.00']],
                ],
                'invalid_product_title',
            ],
            'invalid_utf8_product_description' => [
                [
                    'amount' => '10.00',
                    'currency' => 'USD',
                    'external_order_id' => 'ord-9',
                    'products' => [['title' => 'Item', 'description' => "bad\xFFdesc", 'quantity' => 1, 'unit_amount' => '10.00']],
                ],
                'invalid_product_description',
            ],
        ];

        foreach ($invalidInvoiceCases as $label => [$params, $expectedCode]) {
            try {
                $client->createInvoice($params);
                self::fail('Expected 400 validation failure for case: ' . $label);
            } catch (PaymosException $e) {
                self::assertSame(400, $e->problem->status, 'Case ' . $label);
                self::assertSame($expectedCode, $e->problem->code, 'Case ' . $label);
            }
        }

        // Invalid UTF-8 cancelInvoice reason rejected cleanly
        try {
            $client->cancelInvoice('inv_1234', "invalid\xFFutf8");
            self::fail('Expected invalid UTF-8 cancel reason rejection');
        } catch (PaymosException $e) {
            self::assertSame(400, $e->problem->status);
            self::assertSame('invalid_cancel_reason', $e->problem->code);
        }

        // Nested arrays / objects in Signer::buildCanonicalQuery rejected cleanly without PHP warnings
        foreach ([['status' => [['nested']]], ['bad' => new \stdClass()]] as $badQuery) {
            try {
                Signer::buildCanonicalQuery($badQuery);
                self::fail('Expected non-scalar query rejection');
            } catch (PaymosException $e) {
                self::assertSame(400, $e->problem->status);
                self::assertSame('invalid_query', $e->problem->code);
            }
        }
    }

    public function testCheckoutUrlRejectsSixLevelEncodingAndDoubleSlash(): void
    {
        self::assertTrue(Constants::isAllowedCheckoutUrl('https://checkout.paymos.io/invoice/inv_1234'));
        self::assertTrue(Constants::isAllowedCheckoutUrl('https://pay.paymos.io/i/inv_1234'));

        foreach ([
            'https://checkout.paymos.io/%25252525252e%25252525252e/admin',
            'https://checkout.paymos.io/invoice/inv_1?x=%252525252573k_live_abc',
            'https://checkout.paymos.io//evil.com',
            'https://pay.paymos.io/i//inv_1',
        ] as $badCheckoutUrl) {
            self::assertFalse(
                Constants::isAllowedCheckoutUrl($badCheckoutUrl),
                'Must reject suspicious checkout URL: ' . $badCheckoutUrl
            );
        }
    }

    public function testStrictRfc7231RetryAfterRejectsNegativeAndPermissiveStrings(): void
    {
        $now = 1700000100;
        $rfc7231Date = gmdate(\DateTimeInterface::RFC7231, $now + 5);

        foreach ([
            ['-5', 150000],
            ['next tuesday', 150000],
            [$rfc7231Date, 5_000_000],
        ] as [$headerVal, $expectedMicros]) {
            $attempts = 0;
            $sleeps = [];
            $transport = new class ($attempts, $headerVal) implements TransportInterface {
                private int $attempts;
                private string $retryAfter;

                public function __construct(int &$attempts, string $retryAfter)
                {
                    $this->attempts = &$attempts;
                    $this->retryAfter = $retryAfter;
                }

                public function send(string $method, string $url, array $headers, string $body, array $curlOptions): HttpResponse
                {
                    $this->attempts++;
                    if ($this->attempts === 1) {
                        return new HttpResponse(429, '{"code":"rate_limit","title":"Too Many Requests","detail":"Slow down."}', ['Retry-After' => $this->retryAfter]);
                    }

                    return new HttpResponse(200, '{"items":[],"next_cursor":null}');
                }
            };

            $client = new Client(
                'pk_test_ra',
                'sk_test_ra',
                'prj_1',
                15,
                'sandbox',
                $transport,
                static fn(): int => $now,
                static function (int $us) use (&$sleeps): void {
                    $sleeps[] = $us;
                }
            );

            $client->listInvoices(['limit' => 1]);
            self::assertSame([$expectedMicros], $sleeps, 'Unexpected sleep for Retry-After=' . $headerVal);
        }
    }
}
