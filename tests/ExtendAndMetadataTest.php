<?php

declare(strict_types=1);

namespace Paymos\Flarum\Tests;

use Flarum\Extend;
use Flarum\Http\Exception\TokenMismatchException;
use Flarum\Http\Middleware\CheckCsrfToken;
use Flarum\Http\RequestUtil;
use Flarum\Settings\SettingsRepositoryInterface;
use Flarum\User\Exception\PermissionDeniedException;
use Flarum\User\Guest;
use Flarum\User\User;
use Illuminate\Cache\ArrayStore;
use Illuminate\Cache\Repository as CacheRepository;
use Illuminate\Container\Container;
use Illuminate\Contracts\Cache\Repository as CacheContract;
use Illuminate\Contracts\Events\Dispatcher as EventDispatcherContract;
use Illuminate\Events\Dispatcher as IlluminateEventDispatcher;
use Laminas\Diactoros\Response;
use Laminas\Diactoros\ServerRequest;
use Laminas\Diactoros\Stream;
use Paymos\Flarum\Api\Controller\CreateInvoiceController;
use Paymos\Flarum\Api\Controller\StatusController;
use Paymos\Flarum\Api\Controller\WebhookController;
use Paymos\Flarum\Client;
use Paymos\Flarum\ClientFactory;
use Paymos\Flarum\ClientFactoryInterface;
use Paymos\Flarum\Dedup\DedupStoreInterface;
use Paymos\Flarum\Http\HttpResponse;
use Paymos\Flarum\Http\TransportInterface;
use Paymos\Flarum\Provider\PaymosServiceProvider;
use Paymos\Flarum\WebhookVerifier;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;
use ReflectionProperty;
use Symfony\Component\Yaml\Yaml;

final class ExtendAndMetadataTest extends TestCase
{
    public function testComposerJsonHasValidFlarumAndExtiverseMetadata(): void
    {
        $raw = file_get_contents(dirname(__DIR__) . '/composer.json');
        self::assertIsString($raw);
        $composer = json_decode($raw, true, 32, JSON_THROW_ON_ERROR);

        self::assertSame('paymos/flarum-paymos', $composer['name']);
        self::assertSame('flarum-extension', $composer['type']);
        self::assertSame('MIT', $composer['license']);
        self::assertSame('https://paymos.io/docs/overview', $composer['homepage']);
        self::assertSame('^8.1', $composer['require']['php']);
        self::assertSame('*', $composer['require']['ext-curl']);
        self::assertSame('*', $composer['require']['ext-json']);
        self::assertSame('^1.8', $composer['require']['flarum/core']);
        self::assertCount(4, $composer['require'], 'Only php, ext-curl, ext-json, and flarum/core allowed in require');
        self::assertSame('https://paymos.io/docs/server-sdks', $composer['support']['docs']);
        self::assertSame('Paymos Crypto Payments', $composer['extra']['flarum-extension']['title']);
        self::assertSame('feature', $composer['extra']['flarum-extension']['category']);
        self::assertSame('fas fa-coins', $composer['extra']['flarum-extension']['icon']['name']);
        self::assertSame('#F67617', $composer['extra']['flarum-extension']['icon']['backgroundColor']);
        self::assertSame('#FFFFFF', $composer['extra']['flarum-extension']['icon']['color']);
        self::assertSame('src/', $composer['autoload']['psr-4']['Paymos\\Flarum\\']);
    }

    public function testLocaleEnYmlAndAdminJsBundleAreConsistentAndComplete(): void
    {
        $localeFile = dirname(__DIR__) . '/locale/en.yml';
        $adminJsFile = dirname(__DIR__) . '/js/dist/admin.js';
        self::assertFileExists($localeFile);
        self::assertFileExists($adminJsFile);

        $parsed = Yaml::parseFile($localeFile);
        self::assertIsArray($parsed);
        self::assertArrayHasKey('paymos-paymos', $parsed);
        self::assertArrayHasKey('admin', $parsed['paymos-paymos']);
        self::assertArrayHasKey('settings', $parsed['paymos-paymos']['admin']);
        self::assertArrayHasKey('permissions', $parsed['paymos-paymos']['admin']);

        $adminJs = file_get_contents($adminJsFile);
        self::assertIsString($adminJs);
        self::assertStringContainsString("app.initializers.add('paymos-paymos'", $adminJs);
        self::assertStringContainsString("app.extensionData", $adminJs);
        self::assertStringContainsString("for('paymos-paymos')", $adminJs);
        self::assertStringContainsString("permission: 'paymos.createInvoices'", $adminJs);

        // Every locale/en.yml setting and permission key MUST be wired in js/dist/admin.js!
        foreach (array_keys($parsed['paymos-paymos']['admin']['settings']) as $key) {
            self::assertStringContainsString(
                'paymos-paymos.admin.settings.' . $key,
                $adminJs,
                'Missing locale key in js/dist/admin.js: ' . $key
            );
        }
        foreach (array_keys($parsed['paymos-paymos']['admin']['permissions']) as $key) {
            self::assertStringContainsString(
                'paymos-paymos.admin.permissions.' . $key,
                $adminJs,
                'Missing permission locale key in js/dist/admin.js: ' . $key
            );
        }

        // Verify all 3 secret settings use masked password inputs in Admin UI
        foreach (['paymos.api_secret', 'paymos.webhook_secret', 'paymos.secondary_webhook_secret'] as $secretSetting) {
            self::assertMatchesRegularExpression(
                "/setting:\s*'" . preg_quote($secretSetting, '/') . "',\s*type:\s*'password'/",
                $adminJs
            );
        }
    }

    public function testExtendPhpRegistersRealFlarumExtendersCsrfExemptionAndZeroSecretForumSerialization(): void
    {
        $extenders = require dirname(__DIR__) . '/extend.php';
        self::assertIsArray($extenders);
        self::assertCount(6, $extenders);

        self::assertInstanceOf(Extend\Frontend::class, $extenders[0]);
        self::assertInstanceOf(Extend\Locales::class, $extenders[1]);
        self::assertInstanceOf(Extend\Settings::class, $extenders[2]);
        self::assertInstanceOf(Extend\Routes::class, $extenders[3]);
        self::assertInstanceOf(Extend\Csrf::class, $extenders[4]);
        self::assertInstanceOf(Extend\ServiceProvider::class, $extenders[5]);

        // Verify Extend\Frontend('admin') points to existing js/dist/admin.js
        $frontendProp = new ReflectionProperty(Extend\Frontend::class, 'frontend');
        $frontendProp->setAccessible(true);
        self::assertSame('admin', $frontendProp->getValue($extenders[0]));
        $jsProp = new ReflectionProperty(Extend\Frontend::class, 'js');
        $jsProp->setAccessible(true);
        $jsPath = $jsProp->getValue($extenders[0]);
        self::assertIsString($jsPath);
        self::assertFileExists($jsPath);
        self::assertStringEndsWith('admin.js', $jsPath);

        // Verify Extend\Settings NEVER serializes api_key, api_secret, or webhook_secret to forum!
        $settingsProp = new ReflectionProperty(Extend\Settings::class, 'settings');
        $settingsProp->setAccessible(true);
        /** @var array<string, array<string, mixed>> $serialized */
        $serialized = $settingsProp->getValue($extenders[2]);
        self::assertSame(['paymos.enabled'], array_keys($serialized));
        self::assertSame('paymosEnabled', $serialized['paymos.enabled']['attributeName']);
        self::assertSame('boolval', $serialized['paymos.enabled']['callback']);

        $defaultsProp = new ReflectionProperty(Extend\Settings::class, 'defaults');
        $defaultsProp->setAccessible(true);
        /** @var array<string, mixed> $defaults */
        $defaults = $defaultsProp->getValue($extenders[2]);
        self::assertSame(300, $defaults['paymos.webhook_tolerance']);

        // Verify Extend\Routes registers all 3 API routes
        $routesProp = new ReflectionProperty(Extend\Routes::class, 'routes');
        $routesProp->setAccessible(true);
        /** @var list<array{method:string, path:string, name:string, handler:string}> $routes */
        $routes = $routesProp->getValue($extenders[3]);
        self::assertCount(3, $routes);
        self::assertSame(['POST', '/paymos/webhook', 'paymos.webhook', WebhookController::class], array_values($routes[0]));
        self::assertSame(['GET', '/paymos/status', 'paymos.status', StatusController::class], array_values($routes[1]));
        self::assertSame(['POST', '/paymos/invoices', 'paymos.invoices.create', CreateInvoiceController::class], array_values($routes[2]));

        // Verify Extend\Csrf exempts ONLY paymos.webhook and passes REAL Flarum CheckCsrfToken middleware!
        $csrfProp = new ReflectionProperty(Extend\Csrf::class, 'csrfExemptRoutes');
        $csrfProp->setAccessible(true);
        /** @var list<string> $exempt */
        $exempt = $csrfProp->getValue($extenders[4]);
        self::assertSame(['paymos.webhook'], $exempt);

        $csrfMiddleware = new CheckCsrfToken($exempt);
        $okHandler = new class implements RequestHandlerInterface {
            public function handle(ServerRequestInterface $request): ResponseInterface
            {
                return new Response('php://memory', 200);
            }
        };

        $webhookReq = (new ServerRequest([], [], '/api/paymos/webhook', 'POST'))
            ->withAttribute('routeName', 'paymos.webhook');
        self::assertSame(200, $csrfMiddleware->process($webhookReq, $okHandler)->getStatusCode());

        // Non-exempt POST route (paymos.invoices.create) MUST fail CSRF without matching token
        $fakeSession = new class {
            public function token(): string
            {
                return 'expected_csrf_token';
            }
        };
        $invoiceReq = (new ServerRequest([], [], '/api/paymos/invoices', 'POST'))
            ->withAttribute('routeName', 'paymos.invoices.create')
            ->withAttribute('session', $fakeSession);
        $this->expectException(TokenMismatchException::class);
        $csrfMiddleware->process($invoiceReq, $okHandler);
    }

    public function testServiceProviderResolvesControllersAndServicesFromRealContainer(): void
    {
        $container = new Container();
        $settings = self::makeSettings([
            'paymos.enabled' => '1',
            'paymos.api_key' => 'pk_test_di_key',
            'paymos.api_secret' => 'sk_test_di_secret',
            'paymos.project_id' => 'prj_di_1',
            'paymos.webhook_secret' => 'whsec_di_primary',
            'paymos.secondary_webhook_secret' => 'whsec_di_secondary',
            'paymos.webhook_tolerance' => '240',
            'paymos.http_timeout' => '20',
        ]);

        $container->instance(SettingsRepositoryInterface::class, $settings);
        $container->instance(CacheContract::class, new CacheRepository(new ArrayStore()));
        $container->instance(EventDispatcherContract::class, new IlluminateEventDispatcher());

        $provider = new PaymosServiceProvider($container);
        $provider->register();

        $factory = $container->make(ClientFactoryInterface::class);
        self::assertInstanceOf(ClientFactory::class, $factory);

        $client = $container->make(Client::class);
        self::assertInstanceOf(Client::class, $client);
        self::assertTrue($client->hasCredentials());

        $verifier = $container->make(WebhookVerifier::class);
        self::assertInstanceOf(WebhookVerifier::class, $verifier);
        self::assertTrue($verifier->hasSecrets());
        self::assertSame(240, $verifier->getToleranceSeconds());

        $dedup = $container->make(DedupStoreInterface::class);
        self::assertInstanceOf(DedupStoreInterface::class, $dedup);

        self::assertInstanceOf(WebhookController::class, $container->make(WebhookController::class));
        self::assertInstanceOf(StatusController::class, $container->make(StatusController::class));
        self::assertInstanceOf(CreateInvoiceController::class, $container->make(CreateInvoiceController::class));
    }

    public function testMalformedSettingsStillReturnRfc9457403ForGuestsAndSafeDiagnosticsForAdmins(): void
    {
        $container = new Container();
        // Deliberately corrupted stored credentials (widget key + control char secret)
        $badSettings = self::makeSettings([
            'paymos.enabled' => '1',
            'paymos.api_key' => 'wgt_malformed_key',
            'paymos.api_secret' => "bad\x00secret",
            'paymos.project_id' => 'prj_1',
            'paymos.webhook_secret' => "bad\x00whsec",
        ]);

        $container->instance(SettingsRepositoryInterface::class, $badSettings);
        $container->instance(CacheContract::class, new CacheRepository(new ArrayStore()));
        $container->instance(EventDispatcherContract::class, new IlluminateEventDispatcher());

        $provider = new PaymosServiceProvider($container);
        $provider->register();

        // DI resolution MUST succeed without throwing on malformed settings!
        $statusCtrlFromDi = $container->make(StatusController::class);
        $invoiceCtrlFromDi = $container->make(CreateInvoiceController::class);

        $guest = new Guest();

        // Guest calling StatusController gets RFC 9457 403 (NEVER 500!)
        $guestStatusRes = $statusCtrlFromDi->handle(
            RequestUtil::withActor(new ServerRequest([], [], '/api/paymos/status', 'GET'), $guest)
        );
        self::assertSame(403, $guestStatusRes->getStatusCode());
        self::assertSame('application/problem+json; charset=utf-8', $guestStatusRes->getHeaderLine('Content-Type'));
        $guestStatusProblem = json_decode((string) $guestStatusRes->getBody(), true, 16, JSON_THROW_ON_ERROR);
        self::assertSame('permission', $guestStatusProblem['code']);

        // Guest calling CreateInvoiceController gets RFC 9457 403 (NEVER 500!)
        $guestInvoiceRes = $invoiceCtrlFromDi->handle(
            RequestUtil::withActor(self::makeJsonPost('/api/paymos/invoices', '{"amount":"10.00","currency":"USD","external_order_id":"ord-1"}'), $guest)
        );
        self::assertSame(403, $guestInvoiceRes->getStatusCode());
        self::assertSame('application/problem+json; charset=utf-8', $guestInvoiceRes->getHeaderLine('Content-Type'));

        // Authorized admin calling StatusController with malformed credentials still gets /v1/time diagnostics + credentials_valid=false
        $probeTransport = new class implements TransportInterface {
            public function send(string $method, string $url, array $headers, string $body, array $curlOptions): HttpResponse
            {
                return new HttpResponse(200, '{"server_time":1700000000}');
            }
        };
        $factoryWithTransport = new ClientFactory($badSettings, $probeTransport, static fn(): int => 1700000000);
        $admin = self::makeAdmin();

        $adminStatusCtrl = new StatusController($factoryWithTransport, $badSettings, new WebhookVerifier([]));
        $adminStatusRes = $adminStatusCtrl->handle(
            RequestUtil::withActor(new ServerRequest([], [], '/api/paymos/status', 'GET'), $admin)
        );
        self::assertSame(200, $adminStatusRes->getStatusCode());
        $statusPayload = json_decode((string) $adminStatusRes->getBody(), true, 16, JSON_THROW_ON_ERROR);
        self::assertTrue($statusPayload['ok']);
        self::assertFalse($statusPayload['credentials_valid']);
        self::assertFalse($statusPayload['credentials_configured']);
        self::assertFalse($statusPayload['webhook_configured']);
        self::assertSame(1700000000, $statusPayload['server_unix_time']);

        // Authorized admin calling CreateInvoiceController with malformed credentials gets clean RFC 9457 400 (never 500!)
        $adminInvoiceCtrl = new CreateInvoiceController($factoryWithTransport);
        $adminInvoiceRes = $adminInvoiceCtrl->handle(
            RequestUtil::withActor(self::makeJsonPost('/api/paymos/invoices', '{"amount":"10.00","currency":"USD","external_order_id":"ord-1"}'), $admin)
        );
        self::assertSame(400, $adminInvoiceRes->getStatusCode());
        self::assertSame('application/problem+json; charset=utf-8', $adminInvoiceRes->getHeaderLine('Content-Type'));
        $adminInvoiceProblem = json_decode((string) $adminInvoiceRes->getBody(), true, 16, JSON_THROW_ON_ERROR);
        self::assertSame('widget_key_not_allowed', $adminInvoiceProblem['code']);
    }

    public function testStatusAndCreateInvoiceControllersEnforceAdminAndPermissionWithoutLeakingSecrets(): void
    {
        $transport = new class implements TransportInterface {
            public function send(string $method, string $url, array $headers, string $body, array $curlOptions): HttpResponse
            {
                if (str_contains($url, '/v1/time')) {
                    return new HttpResponse(200, '{"server_time":1700000000}');
                }

                return new HttpResponse(
                    201,
                    '{"invoice_id":"inv_ctrl_ok","status":"awaiting_client","payment_url":"https://checkout.paymos.io/invoice/inv_ctrl_ok"}'
                );
            }
        };

        $settings = self::makeSettings([
            'paymos.enabled' => true,
            'paymos.api_key' => 'pk_test_ctrl_key',
            'paymos.api_secret' => 'sk_test_ctrl_secret_do_not_leak',
            'paymos.project_id' => 'prj_1',
        ]);
        $clientFactory = new ClientFactory($settings, $transport, static fn(): int => 1700000000);
        $verifier = new WebhookVerifier('whsec_ctrl_secret_do_not_leak');

        $statusCtrl = new StatusController($clientFactory, $settings, $verifier);
        $invoiceCtrl = new CreateInvoiceController($clientFactory);

        $guest = new Guest();
        $admin = self::makeAdmin();
        $permittedUser = new class extends User {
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
        $permittedUser->id = 42;
        $regularUser = new class extends User {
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
                throw new PermissionDeniedException();
            }
        };

        // StatusController rejects guest, regular user, AND non-admin permitted user (STRICTLY admin-only)
        foreach ([$guest, $regularUser, $permittedUser] as $nonAdmin) {
            $req = RequestUtil::withActor(new ServerRequest([], [], '/api/paymos/status', 'GET'), $nonAdmin);
            $res = $statusCtrl->handle($req);
            self::assertSame(403, $res->getStatusCode());
            self::assertSame('application/problem+json; charset=utf-8', $res->getHeaderLine('Content-Type'));
        }

        // StatusController succeeds for admin and NEVER leaks any secrets
        $adminStatusRes = $statusCtrl->handle(RequestUtil::withActor(new ServerRequest([], [], '/api/paymos/status', 'GET'), $admin));
        self::assertSame(200, $adminStatusRes->getStatusCode());
        $statusRaw = (string) $adminStatusRes->getBody();
        self::assertStringNotContainsString('pk_test_ctrl_key', $statusRaw);
        self::assertStringNotContainsString('sk_test_ctrl_secret', $statusRaw);
        self::assertStringNotContainsString('whsec_ctrl_secret', $statusRaw);
        $statusData = json_decode($statusRaw, true, 16, JSON_THROW_ON_ERROR);
        self::assertTrue($statusData['ok']);
        self::assertTrue($statusData['enabled']);
        self::assertTrue($statusData['credentials_configured']);
        self::assertTrue($statusData['credentials_valid']);
        self::assertTrue($statusData['webhook_configured']);
        self::assertSame('https://api.paymos.io', $statusData['api_base_url']);

        // CreateInvoiceController rejects guest & regular user with RFC 9457 403
        $invoicePayload = '{"amount":"25.00","currency":"USD","external_order_id":"forum-order-1"}';
        foreach ([$guest, $regularUser] as $unauthorized) {
            $req = RequestUtil::withActor(self::makeJsonPost('/api/paymos/invoices', $invoicePayload), $unauthorized);
            $res = $invoiceCtrl->handle($req);
            self::assertSame(403, $res->getStatusCode());
            self::assertSame('application/problem+json; charset=utf-8', $res->getHeaderLine('Content-Type'));
        }

        // CreateInvoiceController allows admin AND user with paymos.createInvoices permission
        foreach ([$admin, $permittedUser] as $authorized) {
            $req = RequestUtil::withActor(self::makeJsonPost('/api/paymos/invoices', $invoicePayload), $authorized);
            $res = $invoiceCtrl->handle($req);
            self::assertSame(201, $res->getStatusCode());
            self::assertSame('no-store', $res->getHeaderLine('Cache-Control'));
            self::assertSame('nosniff', $res->getHeaderLine('X-Content-Type-Options'));
            $created = json_decode((string) $res->getBody(), true, 16, JSON_THROW_ON_ERROR);
            self::assertSame('inv_ctrl_ok', $created['invoice_id']);
            self::assertSame('https://checkout.paymos.io/invoice/inv_ctrl_ok', $created['payment_url']);
        }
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
