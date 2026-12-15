<?php

declare(strict_types=1);

use Flarum\Extend;
use Paymos\Flarum\Api\Controller\CreateInvoiceController;
use Paymos\Flarum\Api\Controller\StatusController;
use Paymos\Flarum\Api\Controller\WebhookController;
use Paymos\Flarum\Constants;
use Paymos\Flarum\Provider\PaymosServiceProvider;

return [
    (new Extend\Frontend('admin'))
        ->js(__DIR__ . '/js/dist/admin.js'),

    (new Extend\Locales(__DIR__ . '/locale')),

    (new Extend\Settings())
        ->default('paymos.enabled', false)
        ->default('paymos.webhook_tolerance', Constants::DEFAULT_WEBHOOK_TOLERANCE_SECONDS)
        ->default('paymos.http_timeout', Constants::DEFAULT_HTTP_TIMEOUT_SECONDS)
        ->serializeToForum('paymosEnabled', 'paymos.enabled', 'boolval'),

    (new Extend\Routes('api'))
        ->post('/paymos/webhook', 'paymos.webhook', WebhookController::class)
        ->get('/paymos/status', 'paymos.status', StatusController::class)
        ->post('/paymos/invoices', 'paymos.invoices.create', CreateInvoiceController::class),

    (new Extend\Csrf())
        ->exemptRoute('paymos.webhook'),

    (new Extend\ServiceProvider())
        ->register(PaymosServiceProvider::class),
];
