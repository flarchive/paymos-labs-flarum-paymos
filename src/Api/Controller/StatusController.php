<?php

declare(strict_types=1);

namespace Paymos\Flarum\Api\Controller;

use Flarum\Http\RequestUtil;
use Flarum\Settings\SettingsRepositoryInterface;
use Flarum\User\Exception\PermissionDeniedException;
use Laminas\Diactoros\Response;
use Laminas\Diactoros\Stream;
use Paymos\Flarum\ClientFactoryInterface;
use Paymos\Flarum\PaymosException;
use Paymos\Flarum\ProblemDetails;
use Paymos\Flarum\WebhookVerifier;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;

/**
 * Strictly admin-only PSR-15 status controller for GET /api/paymos/status.
 *
 * Defers Client instantiation until AFTER $actor->assertAdmin() succeeds so unauthenticated
 * or non-admin requests always receive RFC 9457 403 regardless of stored setting state.
 * Probes GET /v1/time on https://api.paymos.io without leaking any credentials or secrets.
 */
final class StatusController implements RequestHandlerInterface
{
    public function __construct(
        private readonly ClientFactoryInterface $clientFactory,
        private readonly SettingsRepositoryInterface $settings,
        private readonly WebhookVerifier $verifier
    ) {
    }

    public function handle(ServerRequestInterface $request): ResponseInterface
    {
        if (strtoupper($request->getMethod()) !== 'GET') {
            return ProblemDetails::fromCode(
                405,
                'method_not_allowed',
                'Method Not Allowed',
                'Paymos status endpoint only accepts HTTP GET requests.'
            )->toResponse(['Allow' => 'GET']);
        }

        if ($request->getAttribute('actorReference') === null) {
            return ProblemDetails::fromCode(
                403,
                'permission',
                'Forbidden',
                'Administrator authorization is required.'
            )->toResponse();
        }

        try {
            $actor = RequestUtil::getActor($request);
            $actor->assertAdmin();
        } catch (PermissionDeniedException) {
            return ProblemDetails::fromCode(
                403,
                'permission',
                'Forbidden',
                'Administrator authorization is required.'
            )->toResponse();
        } catch (\Throwable) {
            return ProblemDetails::fromCode(
                403,
                'permission',
                'Forbidden',
                'Administrator authorization is required.'
            )->toResponse();
        }

        $credentialsValid = true;
        try {
            $client = $this->clientFactory->create();
        } catch (PaymosException) {
            $credentialsValid = false;
            $client = $this->clientFactory->createPublicProbeClient();
        } catch (\Throwable) {
            return ProblemDetails::fromCode(
                500,
                'server',
                'Internal Server Error',
                'Failed to initialize Paymos status diagnostic.'
            )->toResponse();
        }

        try {
            $status = $client->testConnection();
        } catch (PaymosException $exception) {
            return $exception->problem->toResponse();
        } catch (\Throwable) {
            return ProblemDetails::fromCode(
                502,
                'upstream_error',
                'Bad Gateway',
                'Failed to verify connectivity to https://api.paymos.io.'
            )->toResponse();
        }

        $status['enabled'] = (bool) $this->settings->get('paymos.enabled', false);
        $status['credentials_valid'] = $credentialsValid;
        $status['webhook_configured'] = $this->verifier->hasSecrets();

        return self::jsonResponse(200, $status);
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
