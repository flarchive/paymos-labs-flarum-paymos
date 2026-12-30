<?php

declare(strict_types=1);

namespace Paymos\Flarum\Http;

/**
 * Pluggable HTTPS transport abstraction for Paymos Merchant API v1 requests.
 */
interface TransportInterface
{
    /**
     * Execute an outbound HTTP request to https://api.paymos.io.
     *
     * @param array<string, string> $headers
     * @param array<int, mixed> $curlOptions
     */
    public function send(
        string $method,
        string $url,
        array $headers,
        string $body,
        array $curlOptions
    ): HttpResponse;
}
