<?php

declare(strict_types=1);

namespace Paymos\Flarum\Dedup;

use Illuminate\Contracts\Cache\Repository as CacheRepository;
use Paymos\Flarum\Constants;

/**
 * Illuminate Cache-backed atomic deduplication store with monotonic terminal status tracking.
 *
 * Uses CacheRepository::add() for atomic claim-before-dispatch across workers and
 * CacheRepository::forget() for rollback when a listener throws.
 */
final class CacheDedupStore implements DedupStoreInterface
{
    private const EVENT_PREFIX = 'paymos:flarum:evt:';
    private const TERMINAL_PREFIX = 'paymos:flarum:term:';

    private ?CacheRepository $cache;

    /** @var array<string, int> In-memory fallback map key => expiresAt */
    private array $memoryClaims = [];

    /** @var array<string, array{status:string, expires_at:int}> */
    private array $memoryTerminals = [];

    /** @var callable(): int */
    private $clock;

    /**
     * @param callable(): int|null $clock Optional Unix-seconds clock for deterministic tests.
     */
    public function __construct(?CacheRepository $cache = null, ?callable $clock = null)
    {
        $this->cache = $cache;
        $this->clock = $clock ?? static fn(): int => time();
    }

    public function claim(string $eventId, int $ttlSeconds = 604800): bool
    {
        $key = self::eventKey($eventId);
        $ttl = max(1, $ttlSeconds);

        if ($this->cache !== null) {
            return (bool) $this->cache->add($key, ($this->clock)(), $ttl);
        }

        $now = ($this->clock)();
        $this->purgeExpiredMemory($now);
        if (isset($this->memoryClaims[$key])) {
            return false;
        }
        $this->memoryClaims[$key] = $now + $ttl;

        return true;
    }

    public function release(string $eventId): void
    {
        $key = self::eventKey($eventId);

        if ($this->cache !== null) {
            $this->cache->forget($key);

            return;
        }

        unset($this->memoryClaims[$key]);
    }

    public function has(string $eventId): bool
    {
        $key = self::eventKey($eventId);

        if ($this->cache !== null) {
            return (bool) $this->cache->has($key);
        }

        $now = ($this->clock)();
        $this->purgeExpiredMemory($now);

        return isset($this->memoryClaims[$key]);
    }

    public function getTerminalStatus(string $resourceType, string $resourceId): ?string
    {
        $key = self::terminalKey($resourceType, $resourceId);

        if ($this->cache !== null) {
            $val = $this->cache->get($key);

            return is_string($val) && $val !== '' ? $val : null;
        }

        $now = ($this->clock)();
        $this->purgeExpiredMemory($now);

        return isset($this->memoryTerminals[$key]) ? $this->memoryTerminals[$key]['status'] : null;
    }

    public function isMonotonicTransitionAllowed(string $resourceType, string $resourceId, string $candidateStatus): bool
    {
        $current = $this->getTerminalStatus($resourceType, $resourceId);
        if ($current === null) {
            return true;
        }

        $next = strtolower(trim($candidateStatus));
        if ($next === $current) {
            return true;
        }

        // Canonical Paymos additive late-payment note on expired/underpaid invoices.
        if ($resourceType === 'invoice' && in_array($current, ['expired', 'underpaid'], true) && $next === 'paid_late') {
            return true;
        }

        // Canonical Paymos withdrawal completion rewind event.
        if ($resourceType === 'withdrawal' && $current === 'completed' && $next === 'completion_rewound') {
            return true;
        }

        return false;
    }

    public function recordTerminalStatus(
        string $resourceType,
        string $resourceId,
        string $status,
        int $ttlSeconds = 2592000
    ): bool {
        $cleanType = strtolower(trim($resourceType));
        $cleanStatus = strtolower(trim($status));
        $ttl = max(1, $ttlSeconds);
        $key = self::terminalKey($cleanType, $resourceId);

        if (!$this->isMonotonicTransitionAllowed($cleanType, $resourceId, $cleanStatus)) {
            return false;
        }

        // Handle withdrawal completion rewind by releasing the prior completed terminal marker.
        if ($cleanType === 'withdrawal' && $cleanStatus === 'completion_rewound') {
            if ($this->cache !== null) {
                $this->cache->forget($key);
            } else {
                unset($this->memoryTerminals[$key]);
            }

            return true;
        }

        // Handle additive invoice.paid_late update on expired/underpaid terminal invoices.
        if ($cleanType === 'invoice' && $cleanStatus === 'paid_late') {
            $current = $this->getTerminalStatus($cleanType, $resourceId);
            if ($current !== null && in_array($current, ['expired', 'underpaid'], true)) {
                if ($this->cache !== null) {
                    $this->cache->put($key, $cleanStatus, $ttl);
                } else {
                    $this->memoryTerminals[$key] = ['status' => $cleanStatus, 'expires_at' => ($this->clock)() + $ttl];
                }

                return true;
            }

            return false;
        }

        $allowed = Constants::TERMINAL_STATUSES[$cleanType] ?? [];
        if (!in_array($cleanStatus, $allowed, true)) {
            return false;
        }

        if ($this->cache !== null) {
            return (bool) $this->cache->add($key, $cleanStatus, $ttl);
        }

        $now = ($this->clock)();
        $this->purgeExpiredMemory($now);
        if (isset($this->memoryTerminals[$key])) {
            return false;
        }
        $this->memoryTerminals[$key] = ['status' => $cleanStatus, 'expires_at' => $now + $ttl];

        return true;
    }

    private static function eventKey(string $eventId): string
    {
        return self::EVENT_PREFIX . hash('sha256', trim($eventId));
    }

    private static function terminalKey(string $resourceType, string $resourceId): string
    {
        return self::TERMINAL_PREFIX . hash('sha256', strtolower(trim($resourceType)) . ':' . trim($resourceId));
    }

    private function purgeExpiredMemory(int $now): void
    {
        foreach ($this->memoryClaims as $key => $expiresAt) {
            if ($expiresAt <= $now) {
                unset($this->memoryClaims[$key]);
            }
        }
        foreach ($this->memoryTerminals as $key => $entry) {
            if ($entry['expires_at'] <= $now) {
                unset($this->memoryTerminals[$key]);
            }
        }
    }
}
