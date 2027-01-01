<?php

declare(strict_types=1);

namespace Paymos\Flarum\Tests;

use Flarum\Http\RequestUtil;
use Flarum\Settings\SettingsRepositoryInterface;
use Flarum\User\Exception\PermissionDeniedException;
use Flarum\User\Guest;
use Flarum\User\User;
use Laminas\Diactoros\ServerRequest;
use Laminas\Diactoros\Stream;
use Paymos\Flarum\Api\Controller\CreateInvoiceController;
use Paymos\Flarum\ClientFactory;
use Paymos\Flarum\Constants;
use Paymos\Flarum\Http\HttpResponse;
use Paymos\Flarum\Http\TransportInterface;
use PHPUnit\Framework\TestCase;

final class CreateInvoiceControllerTest extends TestCase
{
    public function testClientExposesDefaultProjectId(): void
    {
        $factory = new ClientFactory(self::makeSettings([
            'paymos.api_key' => 'pk_test_flarum_key',
            'paymos.api_secret' => 'sk_test_flarum_secret',
            'paymos.project_id' => '  prj_default_1  ',
        ]));

        self::assertSame('prj_default_1', $factory->create()->getDefaultProjectId());

        $emptyFactory = new ClientFactory(self::makeSettings([
            'paymos.api_key' => 'pk_test_flarum_key',
            'paymos.api_secret' => 'sk_test_flarum_secret',
            'paymos.project_id' => '',
        ]));

        self::assertSame('', $emptyFactory->create()->getDefaultProjectId());
    }

    public function testNonAdminWithMissingEmptyZeroOrGuestIdentityFailsClosedWith403(): void
    {
        $transport = self::makeRecordingTransport();
        $controller = $this->makeController($transport, 'prj_default_1');
        $payload = '{"amount":"25.00","currency":"USD","external_order_id":"order-1"}';

        $nullIdUser = self::makePermittedUser(null);
        $emptyIdUser = self::makePermittedUser('');
        $whitespaceIdUser = self::makePermittedUser('   ');
        $zeroIdUser = self::makePermittedUser(0);
        $permittedGuest = new class extends Guest {
            public function isAdmin(): bool
            {
                return false;
            }

            public function assertCan($ability, $arguments = null): void
            {
                if ($ability !== 'paymos.createInvoices') {
                    throw new PermissionDeniedException();
                }
            }
        };

        foreach ([$nullIdUser, $emptyIdUser, $whitespaceIdUser, $zeroIdUser, $permittedGuest] as $actor) {
            $request = RequestUtil::withActor(self::makeJsonPost('/api/paymos/invoices', $payload), $actor);
            $response = $controller->handle($request);

            self::assertSame(403, $response->getStatusCode());
            self::assertSame('application/problem+json; charset=utf-8', $response->getHeaderLine('Content-Type'));
            self::assertSame('nosniff', $response->getHeaderLine('X-Content-Type-Options'));
            self::assertSame('no-store', $response->getHeaderLine('Cache-Control'));

            $problem = json_decode((string) $response->getBody(), true, 16, JSON_THROW_ON_ERROR);
            self::assertSame('actor_identity_required', $problem['code']);
        }

        self::assertCount(0, $transport->requests, 'Failed-closed actor checks must never call Paymos API');
    }

    public function testNonAdminRejectsProjectIdCustomerFeePercentAndClientIdOverridesWith403(): void
    {
        $transport = self::makeRecordingTransport();
        $controller = $this->makeController($transport, 'prj_default_1');
        $user = self::makePermittedUser(42);

        $cases = [
            [
                'body' => '{"amount":"25.00","currency":"USD","external_order_id":"ord-1","project_id":"prj_other_99"}',
                'code' => 'forbidden_project_id',
            ],
            [
                'body' => '{"amount":"25.00","currency":"USD","external_order_id":"ord-2","customer_fee_percent":5}',
                'code' => 'forbidden_customer_fee_percent',
            ],
            [
                'body' => '{"amount":"25.00","currency":"USD","external_order_id":"ord-3","customer_fee_percent":0}',
                'code' => 'forbidden_customer_fee_percent',
            ],
            [
                'body' => '{"amount":"25.00","currency":"USD","external_order_id":"ord-4","client_id":"99"}',
                'code' => 'forbidden_client_id',
            ],
            [
                'body' => '{"amount":"25.00","currency":"USD","external_order_id":"ord-5","client_id":42}',
                'code' => 'forbidden_client_id',
            ],
        ];

        foreach ($cases as $case) {
            $request = RequestUtil::withActor(self::makeJsonPost('/api/paymos/invoices', $case['body']), $user);
            $response = $controller->handle($request);

            self::assertSame(403, $response->getStatusCode());
            self::assertSame('application/problem+json; charset=utf-8', $response->getHeaderLine('Content-Type'));
            $problem = json_decode((string) $response->getBody(), true, 16, JSON_THROW_ON_ERROR);
            self::assertSame($case['code'], $problem['code']);
        }

        // Even when no default project_id is configured, a non-admin cannot supply an arbitrary project_id
        $noDefaultController = $this->makeController($transport, '');
        $noDefaultRequest = RequestUtil::withActor(
            self::makeJsonPost('/api/paymos/invoices', '{"amount":"25.00","currency":"USD","external_order_id":"ord-6","project_id":"prj_arbitrary"}'),
            $user
        );
        $noDefaultResponse = $noDefaultController->handle($noDefaultRequest);
        self::assertSame(403, $noDefaultResponse->getStatusCode());
        $noDefaultProblem = json_decode((string) $noDefaultResponse->getBody(), true, 16, JSON_THROW_ON_ERROR);
        self::assertSame('forbidden_project_id', $noDefaultProblem['code']);

        self::assertCount(0, $transport->requests);
    }

    public function testNonAdminValidRequestBindsClientIdPinsDefaultProjectAndScopesExternalOrderId(): void
    {
        $transport = self::makeRecordingTransport();
        $controller = $this->makeController($transport, 'prj_default_1');
        $user = self::makePermittedUser(42);

        // 1. Standard non-admin request binds client_id, pins project_id, and prefixes external_order_id
        $res1 = $controller->handle(RequestUtil::withActor(
            self::makeJsonPost('/api/paymos/invoices', '{"amount":"25.00","currency":"USD","external_order_id":"order-123"}'),
            $user
        ));
        self::assertSame(201, $res1->getStatusCode());
        self::assertCount(1, $transport->requests);
        $wire1 = json_decode($transport->requests[0]['body'], true, 16, JSON_THROW_ON_ERROR);
        self::assertSame('prj_default_1', $wire1['project_id']);
        self::assertSame('42', $wire1['client_id']);
        self::assertSame('flarum-u42-order-123', $wire1['external_order_id']);
        self::assertArrayNotHasKey('customer_fee_percent', $wire1);

        // 2. Matching client_id/project_id and already-prefixed external_order_id are accepted without double-prefixing
        $res2 = $controller->handle(RequestUtil::withActor(
            self::makeJsonPost(
                '/api/paymos/invoices',
                '{"amount":"15.00","currency":"USD","project_id":"prj_default_1","client_id":"42","external_order_id":"flarum-u42-already"}'
            ),
            $user
        ));
        self::assertSame(201, $res2->getStatusCode());
        $wire2 = json_decode($transport->requests[1]['body'], true, 16, JSON_THROW_ON_ERROR);
        self::assertSame('flarum-u42-already', $wire2['external_order_id']);
        self::assertSame('42', $wire2['client_id']);

        // 3. Long 128-char external_order_id is scoped and clamped cleanly to <= 128 UTF-16 code units
        $longOrder = str_repeat('a', 128);
        $res3 = $controller->handle(RequestUtil::withActor(
            self::makeJsonPost(
                '/api/paymos/invoices',
                json_encode(['amount' => '10.00', 'currency' => 'USD', 'external_order_id' => $longOrder], JSON_THROW_ON_ERROR)
            ),
            $user
        ));
        self::assertSame(201, $res3->getStatusCode());
        $wire3 = json_decode($transport->requests[2]['body'], true, 16, JSON_THROW_ON_ERROR);
        self::assertStringStartsWith('flarum-u42-', $wire3['external_order_id']);
        self::assertLessThanOrEqual(128, Constants::utf16Length($wire3['external_order_id']));

        // 4. Reserved wgt_ external_order_id is NOT bypassed by prefixing and still returns 400
        $res4 = $controller->handle(RequestUtil::withActor(
            self::makeJsonPost('/api/paymos/invoices', '{"amount":"10.00","currency":"USD","external_order_id":"wgt_blocked"}'),
            $user
        ));
        self::assertSame(400, $res4->getStatusCode());
        $problem4 = json_decode((string) $res4->getBody(), true, 16, JSON_THROW_ON_ERROR);
        self::assertSame('invalid_external_order_id', $problem4['code']);
        self::assertCount(3, $transport->requests);
    }

    public function testAdminRetainsFullOverrideCapability(): void
    {
        $transport = self::makeRecordingTransport();
        $controller = $this->makeController($transport, 'prj_default_1');
        $admin = self::makeAdmin();

        $response = $controller->handle(RequestUtil::withActor(
            self::makeJsonPost(
                '/api/paymos/invoices',
                '{"amount":"99.00","currency":"USD","project_id":"prj_admin_custom","customer_fee_percent":15,"client_id":"ext-customer-7","external_order_id":"admin-raw-order-1"}'
            ),
            $admin
        ));

        self::assertSame(201, $response->getStatusCode());
        self::assertCount(1, $transport->requests);

        $wire = json_decode($transport->requests[0]['body'], true, 16, JSON_THROW_ON_ERROR);
        self::assertSame('prj_admin_custom', $wire['project_id']);
        self::assertSame(15, $wire['customer_fee_percent']);
        self::assertSame('ext-customer-7', $wire['client_id']);
        self::assertSame('admin-raw-order-1', $wire['external_order_id']);
    }

    private function makeController(TransportInterface $transport, string $defaultProjectId): CreateInvoiceController
    {
        $settings = self::makeSettings([
            'paymos.enabled' => true,
            'paymos.api_key' => 'pk_test_flarum_ctrl',
            'paymos.api_secret' => 'sk_test_flarum_ctrl',
            'paymos.project_id' => $defaultProjectId,
        ]);

        return new CreateInvoiceController(new ClientFactory($settings, $transport, static fn(): int => 1700000000));
    }

    private static function makeRecordingTransport(): TransportInterface
    {
        return new class implements TransportInterface {
            /** @var list<array{method:string, url:string, body:string}> */
            public array $requests = [];

            public function send(string $method, string $url, array $headers, string $body, array $curlOptions): HttpResponse
            {
                $this->requests[] = [
                    'method' => $method,
                    'url' => $url,
                    'body' => $body,
                ];

                return new HttpResponse(
                    201,
                    '{"invoice_id":"inv_flarum_test","status":"awaiting_client","payment_url":"https://checkout.paymos.io/invoice/inv_flarum_test"}'
                );
            }
        };
    }

    private static function makePermittedUser(int|string|null $id): User
    {
        $user = new class extends User {
            public function isAdmin(): bool
            {
                return false;
            }

            public function assertAdmin(): void
            {
                throw new PermissionDeniedException();
            }

            public function assertCan($ability, $arguments = null): void
            {
                if ($ability !== 'paymos.createInvoices') {
                    throw new PermissionDeniedException();
                }
            }
        };
        if ($id !== null) {
            $user->id = $id;
        }

        return $user;
    }

    private static function makeAdmin(): User
    {
        return new class extends User {
            public function isAdmin(): bool
            {
                return true;
            }

            public function assertAdmin(): void
            {
            }
        };
    }

    /**
     * @param array<string, mixed> $initial
     */
    private static function makeSettings(array $initial): SettingsRepositoryInterface
    {
        return new class ($initial) implements SettingsRepositoryInterface {
            /** @var array<string, mixed> */
            private array $values;

            /** @param array<string, mixed> $values */
            public function __construct(array $values)
            {
                $this->values = $values;
            }

            public function all(): array
            {
                return $this->values;
            }

            public function get($key, $default = null)
            {
                return array_key_exists((string) $key, $this->values) ? $this->values[(string) $key] : $default;
            }

            public function set($key, $value)
            {
                $this->values[(string) $key] = $value;
            }

            public function delete($keyLike)
            {
                unset($this->values[(string) $keyLike]);
            }
        };
    }

    private static function makeJsonPost(string $path, string $json): ServerRequest
    {
        $resource = fopen('php://temp', 'r+');
        self::assertIsResource($resource);
        fwrite($resource, $json);
        rewind($resource);

        return new ServerRequest([], [], $path, 'POST', new Stream($resource), ['Content-Type' => 'application/json']);
    }
}
