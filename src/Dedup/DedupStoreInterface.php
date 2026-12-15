<?php

declare(strict_types=1);

namespace Paymos\Flarum\Dedup;

/**
 * Atomic webhook event deduplication and monotonic terminal status tracking store.
 */
interface DedupStoreInterface
{
    /**
     * Atomically claim an event_id before dispatch.
     *
     * Returns true if newly claimed, or false if the event_id was already claimed.
     */
    public function claim(string $eventId, int $ttlSeconds = 604800): bool;

    /**
     * Release a claimed event_id when downstream listener dispatch fails so retries succeed.
     */
    public function release(string $eventId): void;

    /**
     * Check whether an event_id is currently claimed.
     */
    public function has(string $eventId): bool;

    /**
     * Return the last recorded terminal status for a Paymos resource, if any.
     */
    public function getTerminalStatus(string $resourceType, string $resourceId): ?string;

    /**
     * Check whether transitioning a resource to $candidateStatus is monotonically permitted.
     */
    public function isMonotonicTransitionAllowed(string $resourceType, string $resourceId, string $candidateStatus): bool;

    /**
     * Record a terminal status for a Paymos resource monotonically.
     *
     * Returns true if recorded/updated, false if non-terminal or blocked by monotonic protection.
     */
    public function recordTerminalStatus(
        string $resourceType,
        string $resourceId,
        string $status,
        int $ttlSeconds = 2592000
    ): bool;
}
