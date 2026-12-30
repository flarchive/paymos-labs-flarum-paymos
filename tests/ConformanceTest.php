<?php

declare(strict_types=1);

namespace Paymos\Flarum\Tests;

use Paymos\Flarum\Client;
use Paymos\Flarum\Constants;
use Paymos\Flarum\Http\HttpResponse;
use Paymos\Flarum\Http\TransportInterface;
use Paymos\Flarum\PaymosException;
use Paymos\Flarum\ProblemDetails;
use Paymos\Flarum\Signer;
use Paymos\Flarum\WebhookVerifier;
use PHPUnit\Framework\TestCase;

final class ConformanceTest extends TestCase
{
    /** @var array<string, mixed> */
    private static array $contract = [];

    public static function setUpBeforeClass(): void
    {
        $raw = file_get_contents(__DIR__ . '/fixtures/contract.json');
        self::assertIsString($raw);
        self::assertNotSame('', $raw);
        $decoded = json_decode($raw, true, 64, JSON_THROW_ON_ERROR);
        self::assertIsArray($decoded);
        self::$contract = $decoded;
    }

    public function testCanonicalCatalogAssetsNetworksPairsAndFiatCurrencies(): void
    {
        self::assertSame('1.0.0', Constants::VERSION);
        self::assertSame('https://api.paymos.io', Constants::API_BASE_URL);
        self::assertSame(self::$contract['base_url'], Constants::API_BASE_URL);

        // 4 stablecoins (2 decimals) + 1 gold-backed asset XAUT (6 decimals)
        self::assertSame(['USDT', 'USDC', 'USD1', 'DAI'], Constants::STABLECOIN_ASSETS);
        self::assertSame(['XAUT'], Constants::GOLD_BACKED_ASSETS);
        self::assertCount(5, Constants::SUPPORTED_ASSETS);
        self::assertFalse(Constants::isStablecoin('XAUT'));
        self::assertTrue(Constants::isGoldBackedAsset('XAUT'));
        self::assertSame(2, Constants::ASSET_INVOICE_DECIMALS['USDT']);
        self::assertSame(6, Constants::ASSET_INVOICE_DECIMALS['XAUT']);

        // 13 deposit networks, 11 withdrawal networks (NEAR and SUI deposit-only)
        self::assertCount(13, Constants::DEPOSIT_NETWORKS);
        self::assertCount(11, Constants::WITHDRAWAL_NETWORKS);
        self::assertSame(['NEAR', 'SUI'], Constants::DEPOSIT_ONLY_NETWORKS);
        self::assertTrue(Constants::isSupportedDepositNetwork('NEAR'));
        self::assertTrue(Constants::isSupportedDepositNetwork('SUI'));
        self::assertFalse(Constants::isSupportedWithdrawalNetwork('NEAR'));
        self::assertFalse(Constants::isSupportedWithdrawalNetwork('SUI'));

        // Exact 25 deposit pairs and 22 withdrawal pairs
        $depositPairs = Constants::depositAssetNetworkPairs();
        $withdrawalPairs = Constants::withdrawalAssetNetworkPairs();
        self::assertCount(25, $depositPairs);
        self::assertCount(22, $withdrawalPairs);
        self::assertTrue(Constants::isSupportedDepositPair('USDT', 'NEAR'));
        self::assertTrue(Constants::isSupportedDepositPair('USDC', 'SUI'));
        self::assertTrue(Constants::isSupportedDepositPair('XAUT', 'ERC20'));
        self::assertTrue(Constants::isSupportedDepositPair('USD1', 'SOL'));
        self::assertFalse(Constants::isSupportedWithdrawalPair('USDT', 'NEAR'));
        self::assertFalse(Constants::isSupportedWithdrawalPair('USDC', 'SUI'));
        self::assertTrue(Constants::isSupportedWithdrawalPair('USDT', 'PLASMA'));
        self::assertFalse(Constants::isSupportedDepositPair('XAUT', 'TRC20'));

        // Exact 45 ISO 4217 fiat currencies & minor units
        self::assertCount(45, Constants::FIAT_CURRENCY_MINOR_UNITS);
        foreach (['JPY', 'KRW', 'VND', 'CLP'] as $zeroDec) {
            self::assertSame(0, Constants::FIAT_CURRENCY_MINOR_UNITS[$zeroDec]);
        }
        foreach (['BHD', 'KWD'] as $threeDec) {
            self::assertSame(3, Constants::FIAT_CURRENCY_MINOR_UNITS[$threeDec]);
        }
        self::assertSame(2, Constants::FIAT_CURRENCY_MINOR_UNITS['USD']);
        self::assertSame(2, Constants::FIAT_CURRENCY_MINOR_UNITS['EUR']);
    }

    public function testVector01PostSigning(): void
    {
        $v = self::$contract['vectors']['post_signing'];
        self::assertSame($v['body_sha256'], Signer::hashBody($v['body']));

        $sig = Signer::sign(
            $v['api_secret'],
            $v['timestamp'],
            $v['method'],
            $v['path'],
            $v['query'],
            $v['body']
        );
        self::assertSame('AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=', $sig);
        self::assertSame($v['signature'], $sig);

        $headers = Signer::buildSignedHeaders(
            $v['api_key'],
            $v['api_secret'],
            $v['timestamp'],
            $v['method'],
            $v['path'],
            $v['query'],
            $v['body']
        );
        self::assertSame($v['authorization'], $headers['Authorization']);
        self::assertSame($v['timestamp'], $headers['X-Request-Timestamp']);
    }

    public function testVector02PostEmptyBodySigning(): void
    {
        $v = self::$contract['vectors']['post_empty_body_signing'];
        self::assertSame('', Signer::hashBody(''));
        self::assertSame($v['body_sha256'], Signer::hashBody($v['body']));

        $sig = Signer::sign(
            $v['api_secret'],
            $v['timestamp'],
            $v['method'],
            $v['path'],
            $v['query'],
            $v['body']
        );
        self::assertSame('3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8=', $sig);
        self::assertSame($v['signature'], $sig);

        $auth = Signer::buildAuthorizationHeader(
            $v['api_key'],
            $v['api_secret'],
            $v['timestamp'],
            $v['method'],
            $v['path'],
            $v['query'],
            $v['body']
        );
        self::assertSame($v['authorization'], $auth);
    }

    public function testVector03GetQuerySigning(): void
    {
        $v = self::$contract['vectors']['get_query_signing'];

        $builtQuery = Signer::buildCanonicalQuery([
            'status' => ['paid_over', 'paid'],
            'project_id' => 'prj/a',
            'limit' => 50,
            'ignored' => null,
        ]);
        self::assertSame($v['query'], $builtQuery);

        $sig = Signer::sign(
            $v['api_secret'],
            $v['timestamp'],
            $v['method'],
            $v['path'],
            $builtQuery,
            $v['body']
        );
        self::assertSame('O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0=', $sig);
        self::assertSame($v['signature'], $sig);
    }

    public function testVector04PrimaryWebhookDualV1Rotation(): void
    {
        $v = self::$contract['vectors']['webhook'];
        self::assertSame(
            '8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b',
            $v['signature']
        );

        $verifier = new WebhookVerifier($v['secret'], $v['tolerance_seconds']);
        $result = $verifier->verifyAndParseWithMetadata($v['raw_body'], $v['header'], $v['now']);

        self::assertSame($v['timestamp'], $result['timestamp']);
        self::assertSame(1, $result['matched_signatures']);
        self::assertSame('evt_123', $result['payload']['event_id']);
        self::assertSame('invoice.paid', $result['payload']['event_type']);
        self::assertSame('inv_123', $result['payload']['data']['invoice_id']);
    }

    public function testVectors05Through20AllSixteenTonWebhooks(): void
    {
        $suite = self::$contract['vectors']['ton_webhooks'];
        $vectors = $suite['vectors'];
        self::assertCount(16, $vectors, 'Expected exactly 16 TON webhook vectors (20 total conformance vectors)');

        $verifier = new WebhookVerifier($suite['secret'], 300);

        foreach ($vectors as $vector) {
            $parsed = $verifier->verifyAndParse($vector['raw_body'], $vector['header'], $suite['now']);

            self::assertSame($vector['event_id'], $parsed['event_id'], 'Vector ' . $vector['name'] . ' event_id');
            self::assertSame($vector['event_type'], $parsed['event_type'], 'Vector ' . $vector['name'] . ' event_type');
            self::assertSame($vector['version'], $parsed['version'], 'Vector ' . $vector['name'] . ' version');

            foreach ($vector['expect'] as $assertion) {
                $cursor = $parsed['data'];
                foreach ($assertion['path'] as $segment) {
                    self::assertIsArray($cursor);
                    self::assertArrayHasKey(
                        $segment,
                        $cursor,
                        'Missing path segment ' . $segment . ' in vector ' . $vector['name']
                    );
                    $cursor = $cursor[$segment];
                }
                self::assertSame(
                    $assertion['value'],
                    $cursor,
                    'Value mismatch for ' . $vector['name'] . ' at ' . implode('.', $assertion['path'])
                );
            }
        }
    }

    public function testProblemDetailsContractVectors(): void
    {
        $flat = self::$contract['vectors']['problem_details']['flat'];
        $parsedFlat = ProblemDetails::fromApiResponse(
            $flat['status'],
            json_encode($flat, JSON_THROW_ON_ERROR),
            '/v1/withdrawals'
        );
        self::assertSame(409, $parsedFlat->status);
        self::assertSame('about:blank', $parsedFlat->type);
        self::assertSame('Conflict', $parsedFlat->title);
        self::assertSame('conflict', $parsedFlat->code);
        self::assertSame('client_request_id', $parsedFlat->field);

        $multi = self::$contract['vectors']['problem_details']['multi'];
        $parsedMulti = ProblemDetails::fromApiResponse(
            $multi['status'],
            json_encode($multi, JSON_THROW_ON_ERROR),
            '/v1/withdrawals'
        );
        self::assertSame(400, $parsedMulti->status);
        self::assertSame('validation_failed', $parsedMulti->code);
        self::assertCount(1, $parsedMulti->errors);
        self::assertSame('field_required', $parsedMulti->errors[0]['code']);
        self::assertSame('address', $parsedMulti->errors[0]['field']);
        self::assertSame('Required.', $parsedMulti->errors[0]['message']);
    }

    public function testRefundContractRejectsForbiddenFields(): void
    {
        $refundVec = self::$contract['vectors']['refunds']['create'];
        $transport = new class implements TransportInterface {
            public function send(string $method, string $url, array $headers, string $body, array $curlOptions): HttpResponse
            {
                return new HttpResponse(201, '{"withdrawal_id":"wdr_1"}');
            }
        };

        $client = new Client(
            'pk_test_key',
            'sk_test_secret',
            'prj_1',
            15,
            'sandbox',
            $transport,
            static fn(): int => 1700000000
        );

        foreach ($refundVec['rejected_fields'] as $forbiddenField) {
            $params = $refundVec['body'];
            $params[$forbiddenField] = 'override';
            try {
                $client->createRefund($params);
                self::fail('Expected forbidden refund field rejection for ' . $forbiddenField);
            } catch (PaymosException $e) {
                self::assertSame(400, $e->problem->status);
                self::assertSame('forbidden_refund_field', $e->problem->code);
                self::assertSame($forbiddenField, $e->problem->field);
            }
        }
    }

    public function testInvoiceProductsContractVectors(): void
    {
        $invoices = self::$contract['vectors']['invoices'];
        $capturedBodies = [];

        foreach (['create_single_product', 'create_multi_product', 'legacy_without_products', 'null_products'] as $case) {
            $vec = $invoices[$case];
            $transport = new class ($vec['response'], $capturedBodies, $case) implements TransportInterface {
                /** @var array<string, mixed> */
                private array $response;

                /** @var array<string, array<string, mixed>> */
                private array $captured;

                private string $case;

                /**
                 * @param array<string, mixed> $response
                 * @param array<string, array<string, mixed>> $captured
                 */
                public function __construct(array $response, array &$captured, string $case)
                {
                    $this->response = $response;
                    $this->captured = &$captured;
                    $this->case = $case;
                }

                public function send(string $method, string $url, array $headers, string $body, array $curlOptions): HttpResponse
                {
                    $this->captured[$this->case] = json_decode($body, true, 32, JSON_THROW_ON_ERROR);

                    return new HttpResponse(201, json_encode($this->response, JSON_THROW_ON_ERROR));
                }
            };

            $client = new Client(
                'pk_test_key',
                'sk_test_secret',
                '',
                15,
                'sandbox',
                $transport,
                static fn(): int => 1700000000
            );

            $response = $client->createInvoice($vec['body']);
            self::assertSame($vec['response']['invoice_id'], $response['invoice_id']);
            self::assertSame($vec['response']['payment_url'], $response['payment_url']);
        }

        self::assertArrayNotHasKey('description', $capturedBodies['create_multi_product']['products'][1]);
        self::assertArrayNotHasKey('products', $capturedBodies['null_products']);
    }

    public function testWebhookVerifierEnvironmentParityHelperPreservesConformance(): void
    {
        $now = 1700000000;
        self::assertFalse(WebhookVerifier::inferApiKeyIsTest('pk_live_abc'));
        self::assertFalse(WebhookVerifier::inferApiKeyIsTest('rk_live_abc'));
        self::assertTrue(WebhookVerifier::inferApiKeyIsTest('pk_test_abc'));
        self::assertTrue(WebhookVerifier::inferApiKeyIsTest('rk_test_abc'));
        self::assertNull(WebhookVerifier::inferApiKeyIsTest('wgt_malformed_key'));
        self::assertNull(WebhookVerifier::inferApiKeyIsTest(''));

        self::assertFalse(WebhookVerifier::inferWebhookSecretIsTest('whsec_live_1'));
        self::assertTrue(WebhookVerifier::inferWebhookSecretIsTest('whsec_test_1'));
        self::assertNull(WebhookVerifier::inferWebhookSecretIsTest('whsec_generic_1'));

        $verifier = new WebhookVerifier(
            ['whsec_live_primary', 'whsec_test_secondary'],
            300,
            Constants::MAX_WEBHOOK_BODY_BYTES,
            static fn(): int => $now,
            'pk_live_merchant'
        );
        self::assertSame('pk_live_merchant', $verifier->getApiKey());
        self::assertStringNotContainsString('pk_live_merchant', var_export($verifier->__debugInfo(), true));

        $liveBody = '{"event_id":"evt_live_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","is_test":false}}';
        $sigLive = WebhookVerifier::sign($liveBody, 'whsec_live_primary', $now);
        $parsedLive = $verifier->verifyAndParseWithMatchedSecrets($liveBody, $sigLive, $now);
        self::assertSame(['whsec_live_primary'], $parsedLive['matched_secrets']);
        $verifier->assertEnvironmentParity($parsedLive['payload'], $parsedLive['matched_secrets']);

        // Conflicting matched secret prefix whsec_test_secondary vs pk_live_merchant -> 403 environment_mismatch
        $sigTestSecret = WebhookVerifier::sign($liveBody, 'whsec_test_secondary', $now);
        $parsedConflict = $verifier->verifyAndParseWithMatchedSecrets($liveBody, $sigTestSecret, $now);
        self::assertSame(['whsec_test_secondary'], $parsedConflict['matched_secrets']);
        try {
            $verifier->assertEnvironmentParity($parsedConflict['payload'], $parsedConflict['matched_secrets']);
            self::fail('Expected 403 environment_mismatch on conflicting secret prefix.');
        } catch (PaymosException $e) {
            self::assertSame(403, $e->problem->status);
            self::assertSame('environment_mismatch', $e->problem->code);
        }

        // Sandbox/missing/non-boolean data.is_test against pk_live_merchant -> 403 environment_mismatch
        foreach ([
            '{"event_id":"evt_bad_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","is_test":true}}',
            '{"event_id":"evt_bad_2","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1"}}',
            '{"event_id":"evt_bad_3","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","is_test":"false"}}',
            '{"event_id":"evt_bad_4","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","is_test":0}}',
        ] as $badBody) {
            $parsedBad = $verifier->verifyAndParseWithMatchedSecrets(
                $badBody,
                WebhookVerifier::sign($badBody, 'whsec_live_primary', $now),
                $now
            );
            try {
                $verifier->assertEnvironmentParity($parsedBad['payload'], $parsedBad['matched_secrets']);
                self::fail('Expected 403 environment_mismatch for payload: ' . $badBody);
            } catch (PaymosException $e) {
                self::assertSame(403, $e->problem->status);
                self::assertSame('environment_mismatch', $e->problem->code);
            }
        }
    }
}
