<?php

declare(strict_types=1);

namespace Paymos\Flarum\Event;

use Paymos\Flarum\Constants;

/**
 * Flarum domain event dispatched after HMAC-SHA256 verification and atomic deduplication claim.
 */
final class PaymosWebhookReceived
{
    public readonly string $eventId;
    public readonly string $eventType;
    public readonly int $version;
    public readonly int $occurredAt;
    public readonly int $signatureTimestamp;

    /** @var array<string, mixed> */
    public readonly array $payload;

    public readonly string $rawBody;

    /**
     * @param array<string, mixed> $payload
     */
    public function __construct(
        string $eventId,
        string $eventType,
        int $version,
        int $occurredAt,
        int $signatureTimestamp,
        array $payload,
        string $rawBody
    ) {
        $this->eventId = $eventId;
        $this->eventType = $eventType;
        $this->version = $version;
        $this->occurredAt = $occurredAt;
        $this->signatureTimestamp = $signatureTimestamp;
        $this->payload = $payload;
        $this->rawBody = $rawBody;
    }

    /**
     * @return array<string, mixed>
     */
    public function getData(): array
    {
        return isset($this->payload['data']) && is_array($this->payload['data'])
            ? $this->payload['data']
            : [];
    }

    public function isTest(): bool
    {
        $data = $this->getData();

        return (bool) ($data['is_test'] ?? false);
    }

    public function isSettledInvoice(): bool
    {
        return in_array($this->eventType, Constants::SETTLED_INVOICE_EVENT_TYPES, true);
    }

    public function isRefundWithdrawal(): bool
    {
        $data = $this->getData();

        return str_starts_with($this->eventType, 'withdrawal.') && (($data['type'] ?? null) === 'refund');
    }

    public function getInvoiceId(): ?string
    {
        $data = $this->getData();

        return isset($data['invoice_id']) && is_string($data['invoice_id']) && $data['invoice_id'] !== ''
            ? $data['invoice_id']
            : null;
    }

    public function getWithdrawalId(): ?string
    {
        $data = $this->getData();

        return isset($data['withdrawal_id']) && is_string($data['withdrawal_id']) && $data['withdrawal_id'] !== ''
            ? $data['withdrawal_id']
            : null;
    }
}
