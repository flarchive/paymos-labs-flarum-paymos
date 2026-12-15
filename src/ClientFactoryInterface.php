<?php

declare(strict_types=1);

namespace Paymos\Flarum;

/**
 * Lazy factory creating configured Paymos API clients from Flarum settings.
 *
 * Defers credential validation until after HTTP controller authorization checks run.
 */
interface ClientFactoryInterface
{
    /**
     * Create a Paymos Merchant API v1 client configured with stored Flarum settings.
     *
     * @throws PaymosException When stored API credentials or project configuration are malformed.
     */
    public function create(): Client;

    /**
     * Create an unauthenticated Paymos client suitable for GET /v1/time health probes
     * even when stored credentials are missing or malformed.
     */
    public function createPublicProbeClient(): Client;
}
