<?php

declare(strict_types=1);

namespace Paymos\Flarum\Provider;

use Flarum\Foundation\AbstractServiceProvider;
use Flarum\Settings\SettingsRepositoryInterface;
use Illuminate\Contracts\Cache\Repository as CacheRepository;
use Illuminate\Contracts\Container\Container;
use Paymos\Flarum\Client;
use Paymos\Flarum\ClientFactory;
use Paymos\Flarum\ClientFactoryInterface;
use Paymos\Flarum\Constants;
use Paymos\Flarum\Dedup\CacheDedupStore;
use Paymos\Flarum\Dedup\DedupStoreInterface;
use Paymos\Flarum\WebhookVerifier;

/**
 * Flarum service provider binding ClientFactoryInterface, Client, WebhookVerifier,
 * and CacheDedupStore from Flarum's SettingsRepositoryInterface and cache repository.
 *
 * Controllers inject ClientFactoryInterface so credential validation is strictly deferred
 * until AFTER actor authorization checks succeed.
 */
final class PaymosServiceProvider extends AbstractServiceProvider
{
    public function register(): void
    {
        $this->container->singleton(ClientFactory::class, static function (Container $container): ClientFactory {
            /** @var SettingsRepositoryInterface $settings */
            $settings = $container->make(SettingsRepositoryInterface::class);

            return new ClientFactory($settings);
        });

        $this->container->singleton(ClientFactoryInterface::class, static function (Container $container): ClientFactoryInterface {
            /** @var ClientFactory $factory */
            $factory = $container->make(ClientFactory::class);

            return $factory;
        });

        $this->container->bind(Client::class, static function (Container $container): Client {
            /** @var ClientFactoryInterface $factory */
            $factory = $container->make(ClientFactoryInterface::class);

            return $factory->create();
        });

        $this->container->bind(WebhookVerifier::class, static function (Container $container): WebhookVerifier {
            /** @var SettingsRepositoryInterface $settings */
            $settings = $container->make(SettingsRepositoryInterface::class);

            $secrets = [];
            foreach (['paymos.webhook_secret', 'paymos.secondary_webhook_secret'] as $key) {
                $raw = self::readStringSetting($settings, $key);
                if ($raw !== '' && WebhookVerifier::isValidUtf8($raw) && preg_match('/[\x00-\x1F\x7F\s]/', $raw) !== 1) {
                    $secrets[] = $raw;
                }
            }

            $tolerance = self::readBoundedIntSetting(
                $settings,
                'paymos.webhook_tolerance',
                Constants::DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
                Constants::MIN_WEBHOOK_TOLERANCE_SECONDS,
                Constants::MAX_WEBHOOK_TOLERANCE_SECONDS
            );

            $apiKey = self::readStringSetting($settings, 'paymos.api_key');

            return new WebhookVerifier(
                $secrets,
                $tolerance,
                Constants::MAX_WEBHOOK_BODY_BYTES,
                null,
                $apiKey
            );
        });

        $this->container->singleton(CacheDedupStore::class, static function (Container $container): CacheDedupStore {
            $cache = null;
            if ($container->bound(CacheRepository::class)) {
                $resolved = $container->make(CacheRepository::class);
                if ($resolved instanceof CacheRepository) {
                    $cache = $resolved;
                }
            } elseif ($container->bound('cache.store')) {
                $resolved = $container->make('cache.store');
                if ($resolved instanceof CacheRepository) {
                    $cache = $resolved;
                }
            }

            return new CacheDedupStore($cache);
        });

        $this->container->singleton(DedupStoreInterface::class, static function (Container $container): DedupStoreInterface {
            /** @var CacheDedupStore $store */
            $store = $container->make(CacheDedupStore::class);

            return $store;
        });
    }

    private static function readStringSetting(SettingsRepositoryInterface $settings, string $key): string
    {
        $value = $settings->get($key, '');

        return is_string($value) ? trim($value) : '';
    }

    private static function readBoundedIntSetting(
        SettingsRepositoryInterface $settings,
        string $key,
        int $default,
        int $min,
        int $max
    ): int {
        $raw = $settings->get($key, $default);
        if (is_int($raw)) {
            return max($min, min($max, $raw));
        }
        if (is_string($raw) && preg_match('/^-?[0-9]+$/', trim($raw)) === 1) {
            $parsed = filter_var(trim($raw), FILTER_VALIDATE_INT);
            if (is_int($parsed)) {
                return max($min, min($max, $parsed));
            }
        }

        return $default;
    }
}
