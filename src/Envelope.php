<?php

declare(strict_types=1);

namespace Latchberry;

/**
 * Signed envelope verification (API contract section 2).
 * The envelope's `data` field is ignored on purpose: only the signed `payload` is trusted.
 */
final class Envelope
{
    public const CLOCK_SKEW = 300.0; // seconds

    /** Parse an ISO-8601 timestamp to unix seconds (float). Null/"" stays null. */
    public static function parseTime($value): ?float
    {
        if ($value === null || $value === '') {
            return null;
        }
        $re = '/^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?(Z|[+-]\d{2}:?\d{2})?$/';
        if (!preg_match($re, trim((string) $value), $m)) {
            throw new \InvalidArgumentException('Bad timestamp: ' . $value);
        }
        $t = (float) gmmktime((int) $m[4], (int) $m[5], (int) $m[6], (int) $m[2], (int) $m[3], (int) $m[1]);
        if (isset($m[7]) && $m[7] !== '') {
            $t += (float) ('0.' . substr($m[7], 0, 6));
        }
        $tz = $m[8] ?? '';
        if ($tz !== '' && $tz !== 'Z') {
            $sign = $tz[0] === '+' ? 1 : -1;
            $z = str_replace(':', '', substr($tz, 1));
            $t -= $sign * ((int) substr($z, 0, 2) * 3600 + (int) substr($z, 2, 2) * 60);
        }
        return $t;
    }

    /** Accept the dashboard's standard-base64 key (44 chars) or 32 raw bytes. */
    public static function decodePublicKey(string $publicKey): string
    {
        if (strlen($publicKey) === 32 && base64_decode($publicKey, true) === false) {
            return $publicKey;
        }
        $raw = base64_decode($publicKey, true);
        if ($raw === false || strlen($raw) !== 32) {
            throw new \InvalidArgumentException('publicKey must be the 44-character base64 key from the dashboard');
        }
        return $raw;
    }

    public static function ed25519Verify(string $publicKey, string $message, string $signature): bool
    {
        if (strlen($publicKey) !== 32 || strlen($signature) !== 64) {
            return false;
        }
        if (!function_exists('sodium_crypto_sign_verify_detached')) {
            throw new LatchberryException('BAD_SIGNATURE', 'The sodium extension is required (PHP 7.2+ ships it; enable ext-sodium).');
        }
        try {
            return sodium_crypto_sign_verify_detached($signature, $message, $publicKey);
        } catch (\Throwable $e) {
            return false;
        }
    }

    private static function b64($value, string $what): string
    {
        if (!is_string($value)) {
            throw new LatchberryException('BAD_SIGNATURE', "Envelope $what is missing.");
        }
        $raw = base64_decode($value, true);
        if ($raw === false) {
            throw new LatchberryException('BAD_SIGNATURE', "Envelope $what is not valid base64.");
        }
        return $raw;
    }

    /**
     * Run the contract's verification steps and return the trusted payload.
     *
     * @param string|array<string,mixed> $envelope
     * @return array<string,mixed>
     * @throws LatchberryException BAD_SIGNATURE, NONCE_MISMATCH, PRODUCT_MISMATCH, FINGERPRINT_MISMATCH, CLOCK_SKEW
     */
    public static function verify($envelope, string $publicKey, string $product, ?string $nonce = null, ?string $fingerprint = null, ?float $now = null, bool $checkClock = true): array
    {
        if (is_string($envelope)) {
            $decoded = json_decode($envelope, true);
            if (!is_array($decoded)) {
                throw new LatchberryException('BAD_SIGNATURE', 'Envelope is not valid JSON.');
            }
            $envelope = $decoded;
        }
        if (!is_array($envelope)) {
            throw new LatchberryException('BAD_SIGNATURE', 'Envelope must be a JSON object.');
        }
        if (strtolower((string) ($envelope['alg'] ?? 'ed25519')) !== 'ed25519') {
            throw new LatchberryException('BAD_SIGNATURE', 'Unsupported algorithm ' . json_encode($envelope['alg']) . '.');
        }
        $bytes = self::b64($envelope['payload'] ?? null, 'payload');
        $sig = self::b64($envelope['signature'] ?? null, 'signature');
        if (!self::ed25519Verify($publicKey, $bytes, $sig)) {
            throw new LatchberryException('BAD_SIGNATURE', 'Signature does not match the product public key.');
        }
        $p = json_decode($bytes, true);
        if (!is_array($p) || (array_keys($p) === range(0, count($p) - 1) && count($p) > 0)) {
            throw new LatchberryException('BAD_SIGNATURE', 'Signed payload must be a JSON object.');
        }
        if ($nonce !== null && ($p['nonce'] ?? null) !== $nonce) {
            throw new LatchberryException('NONCE_MISMATCH', 'Response nonce does not match the request (possible replay).');
        }
        if (($p['product'] ?? null) !== $product) {
            throw new LatchberryException('PRODUCT_MISMATCH', 'Response is for product ' . json_encode($p['product'] ?? null) . ", not \"$product\".");
        }
        if ($fingerprint !== null && isset($p['fingerprint']) && $p['fingerprint'] !== $fingerprint) {
            throw new LatchberryException('FINGERPRINT_MISMATCH', 'Response is bound to a different device.');
        }
        if ($checkClock) {
            $issued = self::parseTime($p['issued_at'] ?? null);
            $now = $now ?? microtime(true);
            if ($issued !== null && $issued > $now + self::CLOCK_SKEW) {
                throw new LatchberryException('CLOCK_SKEW', 'Response was issued in the future; check the system clock.');
            }
        }
        return $p;
    }

    /** Keep only alg/kid/payload/signature (the untrusted `data` copy is dropped). */
    public static function strip(string $text): string
    {
        $env = json_decode($text, true);
        if (!is_array($env)) {
            return $text;
        }
        $out = [];
        foreach (['alg', 'kid', 'payload', 'signature'] as $k) {
            if (array_key_exists($k, $env)) {
                $out[$k] = $env[$k];
            }
        }
        return (string) json_encode($out, JSON_UNESCAPED_SLASHES);
    }
}
