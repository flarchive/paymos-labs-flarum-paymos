<?php

declare(strict_types=1);

namespace Paymos\Flarum;

use Flarum\Settings\SettingsRepositoryInterface;
use Paymos\Flarum\Http\TransportInterface;

/**
 * Default Flarum settings-backed ClientFactoryInterface implementation.
 */
final class ClientFactory implements ClientFactoryInterface
{
    private ?TransportInterface $transport;

    /** @var callable(): int|null */
    private $clock;

    /** @var callable(int): void|null */
    private $sleeper;

    /**
     * @param callable(): int|null $clock
     * @param callable(int): void|null $sleeper
     */
    public function __construct(
        private readonly SettingsRepositoryInterface $settings,
        ?TransportInterface $transport = null,
        ?callable $clock = null,
        ?callable $sleeper = null
    ) {
        $this->transport = $transport;
        $this->clock = $clock;
        $this->sleeper = $sleeper;
    }

    public function create(): Client
    {
        $apiKey = self::readStringSetting($this->settings, 'paymos.api_key');
        $apiSecret = self::readStringSetting($this->settings, 'paymos.api_secret');
        $projectId = self::readStringSetting($this->settings, 'paymos.project_id');
        $timeout = $this->readTimeout();

        return new Client(
            $apiKey,
            $apiSecret,
            $projectId,
            $timeout,
            '',
            $this->transport,
            $this->clock,
            $this->sleeper
        );
    }

    public function createPublicProbeClient(): Client
    {
        return new Client(
            '',
            '',
            '',
            $this->readTimeout(),
            '',
            $this->transport,
            $this->clock,
            $this->sleeper
        );
    }

    private function readTimeout(): int
    {
        $raw = $this->settings->get('paymos.http_timeout', Constants::DEFAULT_HTTP_TIMEOUT_SECONDS);
        if (is_int($raw)) {
            return max(Constants::MIN_HTTP_TIMEOUT_SECONDS, min(Constants::MAX_HTTP_TIMEOUT_SECONDS, $raw));
        }
        if (is_string($raw) && preg_match('/^-?[0-9]+$/', trim($raw)) === 1) {
            $parsed = filter_var(trim($raw), FILTER_VALIDATE_INT);
            if (is_int($parsed)) {
                return max(Constants::MIN_HTTP_TIMEOUT_SECONDS, min(Constants::MAX_HTTP_TIMEOUT_SECONDS, $parsed));
            }
        }

        return Constants::DEFAULT_HTTP_TIMEOUT_SECONDS;
    }

    private static function readStringSetting(SettingsRepositoryInterface $settings, string $key): string
    {
        $value = $settings->get($key, '');

        return is_string($value) ? trim($value) : '';
    }
}
