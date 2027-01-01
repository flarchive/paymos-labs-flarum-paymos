<?php

declare(strict_types=1);

namespace Paymos\Flarum;

/**
 * Scrubs Paymos API keys, secrets, webhook signing secrets, widget keys,
 * HMAC-SHA256 authorization headers, JSON/key-value secret fields, and v1
 * signature digests before any text is emitted in RFC 9457 responses or diagnostics.
 */
final class Redactor
{
    /**
     * Redact sensitive Paymos credentials and strip unsafe control characters.
     */
    public static function redact(string $text): string
    {
        if ($text === '') {
            return '';
        }

        $clean = preg_replace('/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/', '', $text) ?? $text;
        $clean = str_replace(["\r", "\n"], ' ', $clean);

        $secretKeys = 'api[_-]?key|api[_-]?secret|webhook[_-]?secret|previous[_-]?webhook[_-]?secret|secondary[_-]?webhook[_-]?secret|secret|password|authorization';

        $patterns = [
            '/(?<![A-Za-z0-9_-])(?:pk|sk|rk)_(?:live|test)_[A-Za-z0-9._~+\/=-]+/i' => '[REDACTED_CREDENTIAL]',
            '/(?<![A-Za-z0-9_-])wgt_[A-Za-z0-9._~+\/=-]+/i' => '[REDACTED_WIDGET_KEY]',
            '/(?<![A-Za-z0-9_-])whsec_[A-Za-z0-9._~+\/=-]+/i' => '[REDACTED_WEBHOOK_SECRET]',
            '/\bauthorization\s*[:=]\s*(?:HMAC-SHA256|Bearer|Token|Basic)\s+[^\s,;"\']+/i' => 'authorization=[REDACTED]',
            '/HMAC-SHA256\s+[^\s,;"\']+/i' => 'HMAC-SHA256 [REDACTED]',
            '/\bBearer\s+[A-Za-z0-9._~+\/=-]{8,}/i' => '[REDACTED_AUTH_TOKEN]',
            '/\bBasic\s+[A-Za-z0-9+\/]{8,}={0,2}\b/' => '[REDACTED_AUTH_TOKEN]',
            '/\bv1=[0-9a-fA-F]{32,128}\b/' => 'v1=[REDACTED]',
            '/"(' . $secretKeys . ')"\s*:\s*"(?:[^"\\\\]|\\\\.)*"/i' => '"$1":"[REDACTED]"',
            '/\'(' . $secretKeys . ')\'\s*:\s*\'(?:[^\'\\\\]|\\\\.)*\'/i' => "'\$1':'[REDACTED]'",
            '/\b(' . $secretKeys . ')\s*([:=])\s*"(?:[^"\\\\]|\\\\.)*"/i' => '$1$2"[REDACTED]"',
            '/\b(' . $secretKeys . ')\s*([:=])\s*\'(?:[^\'\\\\]|\\\\.)*\'/i' => "\$1\$2'[REDACTED]'",
            '/\b(' . $secretKeys . ')\s*[:=]\s*[^\s,;"\'}]+/i' => '$1=[REDACTED]',
        ];

        foreach ($patterns as $pattern => $replacement) {
            $replaced = preg_replace($pattern, $replacement, $clean);
            if ($replaced !== null) {
                $clean = $replaced;
            }
        }

        return $clean;
    }
}
