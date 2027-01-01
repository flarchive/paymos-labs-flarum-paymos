<?php

declare(strict_types=1);

namespace Paymos\Flarum\Http;

/**
 * Immutable HTTP response value returned by TransportInterface implementations.
 */
final class HttpResponse
{
    public readonly int $status;
    public readonly string $body;

    /** @var array<string, string> Lowercased response header map. */
    public readonly array $headers;

    /**
     * @param array<string, string> $headers
     */
    public function __construct(int $status, string $body, array $headers = [])
    {
        $this->status = $status;
        $this->body = $body;

        $normalized = [];
        foreach ($headers as $name => $value) {
            $cleanName = strtolower(trim((string) $name));
            if ($cleanName !== '') {
                $normalized[$cleanName] = trim((string) $value);
            }
        }
        $this->headers = $normalized;
    }

    public function getHeader(string $name): ?string
    {
        $key = strtolower(trim($name));

        return $this->headers[$key] ?? null;
    }
}
