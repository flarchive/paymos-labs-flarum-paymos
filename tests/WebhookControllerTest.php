<?php

declare(strict_types=1);

namespace Paymos\Flarum\Tests;

use Illuminate\Cache\ArrayStore;
use Illuminate\Cache\Repository as CacheRepository;
use Illuminate\Events\Dispatcher as IlluminateEventDispatcher;
use Laminas\Diactoros\ServerRequest;
use Laminas\Diactoros\Stream;
use Paymos\Flarum\Api\Controller\WebhookController;
use Paymos\Flarum\Constants;
use Paymos\Flarum\Dedup\CacheDedupStore;
use Paymos\Flarum\Dedup\DedupStoreInterface;
use Paymos\Flarum\Event\PaymosWebhookReceived;
use Paymos\Flarum\PaymosException;
use Paymos\Flarum\WebhookVerifier;
use PHPUnit\Framework\TestCase;

final class WebhookControllerTest extends TestCase
{
    public function testValidSignedPostDispatchesFlarumEventAndDeduplicatesAtomically(): void
    {
        $events = new IlluminateEventDispatcher();
        $received = [];
        $events->listen(PaymosWebhookReceived::class, static function (PaymosWebhookReceived $event) use (&$received): void {
            $received[] = $event;
        });

        $cache = new CacheRepository(new ArrayStore());
        $dedup = new CacheDedupStore($cache, static fn(): int => 1700000000);
        $verifier = new WebhookVerifier(['whsec_primary_secret', 'whsec_secondary_secret'], 300);
        $controller = new WebhookController(
            $verifier,
            $events,
            $dedup,
            604800,
            Constants::MAX_WEBHOOK_BODY_BYTES,
            static fn(): int => 1700000000
        );

        $rawBody = '{"event_id":"evt_flarum_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_flarum_1","status":"paid","is_test":true}}';
        // Signed with rotating secondary secret to prove dual-secret rotation works end-to-end
        $sig = WebhookVerifier::sign($rawBody, 'whsec_secondary_secret', 1700000000);

        $request = self::makeRequest('POST', $rawBody, ['X-Webhook-Signature' => $sig]);
        $response = $controller->handle($request);

        self::assertSame(200, $response->getStatusCode());
        self::assertSame('application/json; charset=utf-8', $response->getHeaderLine('Content-Type'));
        self::assertSame('nosniff', $response->getHeaderLine('X-Content-Type-Options'));
        self::assertSame('no-store', $response->getHeaderLine('Cache-Control'));

        $body = json_decode((string) $response->getBody(), true, 16, JSON_THROW_ON_ERROR);
        self::assertTrue($body['received']);
        self::assertFalse($body['duplicate']);
        self::assertSame('evt_flarum_1', $body['event_id']);
        self::assertSame('invoice.paid', $body['event_type']);

        self::assertCount(1, $received);
        self::assertSame('evt_flarum_1', $received[0]->eventId);
        self::assertSame('inv_flarum_1', $received[0]->getInvoiceId());
        self::assertTrue($received[0]->isSettledInvoice());
        self::assertTrue($received[0]->isTest());
        self::assertSame('paid', $dedup->getTerminalStatus('invoice', 'inv_flarum_1'));

        // Duplicate delivery with same event_id returns 200 duplicate=true and skips re-dispatch
        $dupResponse = $controller->handle(self::makeRequest('POST', $rawBody, ['X-Webhook-Signature' => $sig]));
        self::assertSame(200, $dupResponse->getStatusCode());
        $dupBody = json_decode((string) $dupResponse->getBody(), true, 16, JSON_THROW_ON_ERROR);
        self::assertTrue($dupBody['duplicate']);
        self::assertCount(1, $received);
    }

    public function testMonotonicTerminalStatusBlocksStaleRegressionsAndAllowsLatePayment(): void
    {
        $events = new IlluminateEventDispatcher();
        $dispatchedTypes = [];
        $events->listen(PaymosWebhookReceived::class, static function (PaymosWebhookReceived $event) use (&$dispatchedTypes): void {
            $dispatchedTypes[] = $event->eventType;
        });

        $dedup = new CacheDedupStore(new CacheRepository(new ArrayStore()), static fn(): int => 1700000000);
        $verifier = new WebhookVerifier('whsec_mono_secret', 300);
        $controller = new WebhookController($verifier, $events, $dedup, 604800, Constants::MAX_WEBHOOK_BODY_BYTES, static fn(): int => 1700000000);

        // 1. Invoice reaches terminal "paid"
        $paidBody = '{"event_id":"evt_m1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_m1","status":"paid"}}';
        $res1 = $controller->handle(self::makeRequest('POST', $paidBody, ['X-Webhook-Signature' => WebhookVerifier::sign($paidBody, 'whsec_mono_secret', 1700000000)]));
        self::assertSame(200, $res1->getStatusCode());

        // 2. Out-of-order stale "invoice.confirming" and "invoice.expired" arrive later -> ignored safely, NOT dispatched
        $staleConfirming = '{"event_id":"evt_m2","event_type":"invoice.confirming","version":1,"occurred_at":1699999990,"data":{"invoice_id":"inv_m1","status":"confirming"}}';
        $res2 = $controller->handle(self::makeRequest('POST', $staleConfirming, ['X-Webhook-Signature' => WebhookVerifier::sign($staleConfirming, 'whsec_mono_secret', 1700000000)]));
        self::assertSame(200, $res2->getStatusCode());
        $body2 = json_decode((string) $res2->getBody(), true, 16, JSON_THROW_ON_ERROR);
        self::assertTrue($body2['stale']);

        $staleExpired = '{"event_id":"evt_m3","event_type":"invoice.expired","version":1,"occurred_at":1699999995,"data":{"invoice_id":"inv_m1","status":"expired"}}';
        $res3 = $controller->handle(self::makeRequest('POST', $staleExpired, ['X-Webhook-Signature' => WebhookVerifier::sign($staleExpired, 'whsec_mono_secret', 1700000000)]));
        self::assertSame(200, $res3->getStatusCode());
        $body3 = json_decode((string) $res3->getBody(), true, 16, JSON_THROW_ON_ERROR);
        self::assertTrue($body3['stale']);

        // 3. Separate invoice expires, then receives canonical additive invoice.paid_late -> ALLOWED!
        $expiredBody = '{"event_id":"evt_m4","event_type":"invoice.expired","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_m2","status":"expired"}}';
        $controller->handle(self::makeRequest('POST', $expiredBody, ['X-Webhook-Signature' => WebhookVerifier::sign($expiredBody, 'whsec_mono_secret', 1700000000)]));

        $paidLateBody = '{"event_id":"evt_m5","event_type":"invoice.paid_late","version":1,"occurred_at":1700000010,"data":{"invoice_id":"inv_m2","status":"paid_late"}}';
        $res5 = $controller->handle(self::makeRequest('POST', $paidLateBody, ['X-Webhook-Signature' => WebhookVerifier::sign($paidLateBody, 'whsec_mono_secret', 1700000000)]));
        self::assertSame(200, $res5->getStatusCode());
        $body5 = json_decode((string) $res5->getBody(), true, 16, JSON_THROW_ON_ERROR);
        self::assertArrayNotHasKey('stale', $body5);

        self::assertSame(['invoice.paid', 'invoice.expired', 'invoice.paid_late'], $dispatchedTypes);
    }

    public function testNonPostReturnsRfc9457405WithAllowPostAndSecurityHeaders(): void
    {
        $controller = new WebhookController(new WebhookVerifier('whsec_secret'), new IlluminateEventDispatcher());

        foreach (['GET', 'PUT', 'PATCH', 'DELETE'] as $method) {
            $res = $controller->handle(self::makeRequest($method, ''));
            self::assertSame(405, $res->getStatusCode());
            self::assertSame('POST', $res->getHeaderLine('Allow'));
            self::assertSame('application/problem+json; charset=utf-8', $res->getHeaderLine('Content-Type'));
            self::assertSame('nosniff', $res->getHeaderLine('X-Content-Type-Options'));
            self::assertSame('no-store', $res->getHeaderLine('Cache-Control'));

            $problem = json_decode((string) $res->getBody(), true, 16, JSON_THROW_ON_ERROR);
            self::assertSame('https://paymos.io/docs/errors/codes#method_not_allowed', $problem['type']);
            self::assertSame('method_not_allowed', $problem['code']);
            self::assertSame(405, $problem['status']);
            self::assertArrayNotHasKey('error', $problem);
        }
    }

    public function testBoundedStreamingRejectsBodiesOver2MiBAndInvalidContentLength(): void
    {
        $controller = new WebhookController(new WebhookVerifier('whsec_secret'), new IlluminateEventDispatcher());

        // 1. Streaming > 2 MiB WITHOUT Content-Length header (chunked transfer simulation)
        $oversized = str_repeat('x', Constants::MAX_WEBHOOK_BODY_BYTES + 2048);
        $reqChunked = self::makeRequest('POST', $oversized);
        self::assertFalse($reqChunked->hasHeader('Content-Length'));
        $res1 = $controller->handle($reqChunked);
        self::assertSame(413, $res1->getStatusCode());
        self::assertSame('application/problem+json; charset=utf-8', $res1->getHeaderLine('Content-Type'));
        self::assertSame('nosniff', $res1->getHeaderLine('X-Content-Type-Options'));
        self::assertSame('no-store', $res1->getHeaderLine('Cache-Control'));
        $p1 = json_decode((string) $res1->getBody(), true, 16, JSON_THROW_ON_ERROR);
        self::assertSame('payload_too_large', $p1['code']);

        // 2. Oversized Content-Length header -> 413 before reading body
        $reqCl = self::makeRequest('POST', '{}', ['Content-Length' => (string) (Constants::MAX_WEBHOOK_BODY_BYTES + 1)]);
        $res2 = $controller->handle($reqCl);
        self::assertSame(413, $res2->getStatusCode());

        // 3. Conflicting multiple Content-Length headers -> 400 invalid_content_length
        $reqConflict = self::makeRequest('POST', '{}', ['Content-Length' => ['10', '20']]);
        $res3 = $controller->handle($reqConflict);
        self::assertSame(400, $res3->getStatusCode());
        $p3 = json_decode((string) $res3->getBody(), true, 16, JSON_THROW_ON_ERROR);
        self::assertSame('invalid_content_length', $p3['code']);

        // 4. Malformed Content-Length values -> 400 invalid_content_length
        foreach (['abc', '-1', '012', ''] as $bad) {
            $resBad = $controller->handle(self::makeRequest('POST', '{}', ['Content-Length' => $bad]));
            self::assertSame(400, $resBad->getStatusCode(), 'Expected 400 for Content-Length=' . $bad);
        }
    }

    public function testZeroOracleUniform401AcrossMissingDuplicateExpiredWrongAndUnconfiguredSecret(): void
    {
        $events = new IlluminateEventDispatcher();
        $dispatched = 0;
        $events->listen(PaymosWebhookReceived::class, static function () use (&$dispatched): void {
            $dispatched++;
        });

        $rawBody = '{"event_id":"evt_oracle","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1"}}';
        $validSig = WebhookVerifier::sign($rawBody, 'whsec_real_secret', 1700000000);
        $wrongSig = WebhookVerifier::sign($rawBody, 'whsec_wrong_secret', 1700000000);
        $expiredSig = WebhookVerifier::sign($rawBody, 'whsec_real_secret', 1699999000);
        $leadingZeroSig = 't=01700000000,v1=' . hash_hmac('sha256', '01700000000.' . $rawBody, 'whsec_real_secret');
        $oversizedHeader = $validSig . ',x=' . str_repeat('a', Constants::MAX_WEBHOOK_HEADER_BYTES);

        $configuredCtrl = new WebhookController(new WebhookVerifier('whsec_real_secret', 300), $events, null, 604800, Constants::MAX_WEBHOOK_BODY_BYTES, static fn(): int => 1700000000);
        $unconfiguredCtrl = new WebhookController(new WebhookVerifier([]), $events, null, 604800, Constants::MAX_WEBHOOK_BODY_BYTES, static fn(): int => 1700000000);

        $responses = [
            'missing_header' => $configuredCtrl->handle(self::makeRequest('POST', $rawBody)),
            'duplicate_header' => $configuredCtrl->handle(self::makeRequest('POST', $rawBody, ['X-Webhook-Signature' => [$validSig, $validSig]])),
            'wrong_secret' => $configuredCtrl->handle(self::makeRequest('POST', $rawBody, ['X-Webhook-Signature' => $wrongSig])),
            'expired_ts' => $configuredCtrl->handle(self::makeRequest('POST', $rawBody, ['X-Webhook-Signature' => $expiredSig])),
            'leading_zero_ts' => $configuredCtrl->handle(self::makeRequest('POST', $rawBody, ['X-Webhook-Signature' => $leadingZeroSig])),
            'oversized_header' => $configuredCtrl->handle(self::makeRequest('POST', $rawBody, ['X-Webhook-Signature' => $oversizedHeader])),
            'unconfigured_secret' => $unconfiguredCtrl->handle(self::makeRequest('POST', $rawBody, ['X-Webhook-Signature' => $validSig])),
        ];

        $baselineBody = (string) $responses['missing_header']->getBody();
        foreach ($responses as $label => $res) {
            self::assertSame(401, $res->getStatusCode(), 'Case ' . $label . ' must return 401');
            self::assertSame('application/problem+json; charset=utf-8', $res->getHeaderLine('Content-Type'));
            self::assertSame('nosniff', $res->getHeaderLine('X-Content-Type-Options'));
            self::assertSame('no-store', $res->getHeaderLine('Cache-Control'));
            self::assertSame($baselineBody, (string) $res->getBody(), 'Case ' . $label . ' must be byte-identical (zero oracle)');
        }

        $decoded = json_decode($baselineBody, true, 16, JSON_THROW_ON_ERROR);
        self::assertSame('invalid_webhook_signature', $decoded['code']);
        self::assertSame('https://paymos.io/docs/errors/codes#invalid_webhook_signature', $decoded['type']);
        self::assertSame(0, $dispatched);
    }

    public function testControlCharactersAroundSignatureHeaderFailClosedWith401(): void
    {
        $rawBody = '{"event_id":"evt_ctl_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_ctl_1"}}';
        $validSig = WebhookVerifier::sign($rawBody, 'whsec_ctl_secret', 1700000000);

        // RFC 9110 OWS (space and horizontal tab) is permitted
        self::assertSame(
            $validSig,
            WebhookVerifier::extractSignatureHeader(['X-Webhook-Signature' => " \t" . $validSig . "\t "])
        );

        // NUL/CR/LF around a valid signature MUST fail closed with 401 invalid_webhook_signature!
        try {
            WebhookVerifier::extractSignatureHeader(['X-Webhook-Signature' => "\x00\r\n" . $validSig . "\r\n\x00"]);
            self::fail('Expected 401 on control characters around X-Webhook-Signature');
        } catch (PaymosException $e) {
            self::assertSame(401, $e->problem->status);
            self::assertSame('invalid_webhook_signature', $e->problem->code);
        }
    }

    public function testInvalidUtf8BodyIsRejected(): void
    {
        $invalidUtf8 = "{\"event_id\":\"evt_bad\",\"data\":{\"\xFF\xFE\":\"x\"}}";
        $sig = WebhookVerifier::sign($invalidUtf8, 'whsec_utf8_secret', 1700000000);
        $verifier = new WebhookVerifier('whsec_utf8_secret', 300);

        self::assertFalse($verifier->verify($invalidUtf8, $sig, 1700000000));
        try {
            $verifier->verifyStrict($invalidUtf8, $sig, 1700000000);
            self::fail('Expected PaymosException on invalid UTF-8 body');
        } catch (PaymosException $e) {
            self::assertSame(400, $e->problem->status);
            self::assertSame('invalid_webhook_encoding', $e->problem->code);
        }
    }

    public function testListenerFailureRollsBackDedupClaimAndNeverLeaksExceptionMessage(): void
    {
        $shouldFail = true;
        $attempts = 0;

        $events = new IlluminateEventDispatcher();
        $events->listen(PaymosWebhookReceived::class, static function () use (&$shouldFail, &$attempts): void {
            $attempts++;
            if ($shouldFail) {
                throw new \RuntimeException('Internal DB crash with sk_live_secret_do_not_leak');
            }
        });

        $dedup = new CacheDedupStore(new CacheRepository(new ArrayStore()), static fn(): int => 1700000000);
        $verifier = new WebhookVerifier('whsec_rollback_secret', 300);
        $controller = new WebhookController($verifier, $events, $dedup, 604800, Constants::MAX_WEBHOOK_BODY_BYTES, static fn(): int => 1700000000);

        $rawBody = '{"event_id":"evt_rb_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_rb_1","status":"paid"}}';
        $sig = WebhookVerifier::sign($rawBody, 'whsec_rollback_secret', 1700000000);

        // First attempt fails -> 500 RFC 9457 with zero leaked message and dedup claim released!
        $res1 = $controller->handle(self::makeRequest('POST', $rawBody, ['X-Webhook-Signature' => $sig]));
        self::assertSame(500, $res1->getStatusCode());
        self::assertSame('application/problem+json; charset=utf-8', $res1->getHeaderLine('Content-Type'));
        self::assertSame('no-store', $res1->getHeaderLine('Cache-Control'));
        self::assertSame('nosniff', $res1->getHeaderLine('X-Content-Type-Options'));
        $body1 = (string) $res1->getBody();
        self::assertStringNotContainsString('Internal DB crash', $body1);
        self::assertStringNotContainsString('sk_live_secret_do_not_leak', $body1);
        self::assertFalse($dedup->has('evt_rb_1'));
        self::assertNull($dedup->getTerminalStatus('invoice', 'inv_rb_1'));

        // Retry succeeds cleanly because claim was rolled back!
        $shouldFail = false;
        $res2 = $controller->handle(self::makeRequest('POST', $rawBody, ['X-Webhook-Signature' => $sig]));
        self::assertSame(200, $res2->getStatusCode());
        self::assertSame(2, $attempts);
        self::assertTrue($dedup->has('evt_rb_1'));
        self::assertSame('paid', $dedup->getTerminalStatus('invoice', 'inv_rb_1'));
    }

    public function testThrowingDedupStoreReturnsSafeRfc9457500WithoutDispatch(): void
    {
        $events = new IlluminateEventDispatcher();
        $dispatched = 0;
        $events->listen(PaymosWebhookReceived::class, static function () use (&$dispatched): void {
            $dispatched++;
        });

        $brokenStore = new class implements DedupStoreInterface {
            public function claim(string $eventId, int $ttlSeconds = 604800): bool
            {
                throw new \RuntimeException('Redis auth error sk_live_redis_leak');
            }

            public function release(string $eventId): void
            {
            }

            public function has(string $eventId): bool
            {
                return false;
            }

            public function getTerminalStatus(string $resourceType, string $resourceId): ?string
            {
                return null;
            }

            public function isMonotonicTransitionAllowed(string $resourceType, string $resourceId, string $candidateStatus): bool
            {
                return true;
            }

            public function recordTerminalStatus(string $resourceType, string $resourceId, string $status, int $ttlSeconds = 2592000): bool
            {
                return true;
            }
        };

        $rawBody = '{"event_id":"evt_err_store","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1"}}';
        $sig = WebhookVerifier::sign($rawBody, 'whsec_secret', 1700000000);
        $controller = new WebhookController(new WebhookVerifier('whsec_secret'), $events, $brokenStore, 604800, Constants::MAX_WEBHOOK_BODY_BYTES, static fn(): int => 1700000000);

        $res = $controller->handle(self::makeRequest('POST', $rawBody, ['X-Webhook-Signature' => $sig]));
        self::assertSame(0, $dispatched);
        self::assertSame(500, $res->getStatusCode());
        self::assertStringNotContainsString('Redis auth error', (string) $res->getBody());
        self::assertStringNotContainsString('sk_live_redis_leak', (string) $res->getBody());
    }

    public function testEnvironmentParityRejectsMismatchedMissingNonBooleanAndConflictingSecretsBeforeDedup(): void
    {
        $events = new IlluminateEventDispatcher();
        $received = [];
        $events->listen(PaymosWebhookReceived::class, static function (PaymosWebhookReceived $event) use (&$received): void {
            $received[] = $event;
        });

        $now = 1700000000;
        $dedup = new CacheDedupStore(new CacheRepository(new ArrayStore()), static fn(): int => $now);
        $verifier = new WebhookVerifier(
            ['whsec_live_primary', 'whsec_test_secondary'],
            300,
            Constants::MAX_WEBHOOK_BODY_BYTES,
            static fn(): int => $now,
            'pk_live_flarum_key'
        );
        $controller = new WebhookController(
            $verifier,
            $events,
            $dedup,
            604800,
            Constants::MAX_WEBHOOK_BODY_BYTES,
            static fn(): int => $now
        );

        $badPayloads = [
            'sandbox_bool' => '{"event_id":"evt_fenv_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","is_test":true}}',
            'missing_flag' => '{"event_id":"evt_fenv_2","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_2"}}',
            'null_flag' => '{"event_id":"evt_fenv_3","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_3","is_test":null}}',
            'string_flag' => '{"event_id":"evt_fenv_4","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_4","is_test":"false"}}',
            'int_flag' => '{"event_id":"evt_fenv_5","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_5","is_test":0}}',
        ];

        foreach ($badPayloads as $case => $rawBody) {
            $sig = WebhookVerifier::sign($rawBody, 'whsec_live_primary', $now);
            $res = $controller->handle(self::makeRequest('POST', $rawBody, ['X-Webhook-Signature' => $sig]));
            self::assertSame(403, $res->getStatusCode(), 'Expected 403 for case ' . $case);
            self::assertSame('application/problem+json; charset=utf-8', $res->getHeaderLine('Content-Type'));
            self::assertSame('nosniff', $res->getHeaderLine('X-Content-Type-Options'));
            self::assertSame('no-store', $res->getHeaderLine('Cache-Control'));
            $problem = json_decode((string) $res->getBody(), true, 16, JSON_THROW_ON_ERROR);
            self::assertSame('environment_mismatch', $problem['code']);
        }

        // Conflicting matched secret prefix whsec_test_secondary against pk_live_* -> 403 even with is_test=false
        $liveBody = '{"event_id":"evt_fenv_6","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_6","status":"paid","is_test":false}}';
        $conflictRes = $controller->handle(self::makeRequest('POST', $liveBody, [
            'X-Webhook-Signature' => WebhookVerifier::sign($liveBody, 'whsec_test_secondary', $now),
        ]));
        self::assertSame(403, $conflictRes->getStatusCode());
        self::assertSame('environment_mismatch', json_decode((string) $conflictRes->getBody(), true, 16, JSON_THROW_ON_ERROR)['code']);
        self::assertCount(0, $received);
        self::assertFalse($dedup->has('evt_fenv_6'));

        // Valid live delivery (pk_live_* + whsec_live_primary + is_test=false) -> 200
        $okRes = $controller->handle(self::makeRequest('POST', $liveBody, [
            'X-Webhook-Signature' => WebhookVerifier::sign($liveBody, 'whsec_live_primary', $now),
        ]));
        self::assertSame(200, $okRes->getStatusCode());
        self::assertCount(1, $received);
        self::assertTrue($dedup->has('evt_fenv_6'));
    }

    /**
     * @param array<string, string|list<string>> $headers
     */
    private static function makeRequest(string $method, string $rawBody, array $headers = []): ServerRequest
    {
        $resource = fopen('php://temp', 'r+');
        self::assertIsResource($resource);
        fwrite($resource, $rawBody);
        rewind($resource);

        return new ServerRequest(
            [],
            [],
            '/api/paymos/webhook',
            $method,
            new Stream($resource),
            $headers
        );
    }
}
