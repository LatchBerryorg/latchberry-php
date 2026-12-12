<?php

declare(strict_types=1);

namespace Latchberry;

/** Verify outgoing Latchberry webhooks (contract section 6). */
final class Webhooks
{
    public const SIGNATURE_HEADER = 'Latchberry-Signature';

    /** Build a `Latchberry-Signature` header value (useful in tests). */
    public static function sign(string $secret, string $rawBody, ?int $timestamp = null): string
    {
        $t = $timestamp ?? time();
        return 't=' . $t . ',v1=' . hash_hmac('sha256', $t . '.' . $rawBody, $secret);
    }

    /**
     * Check the `Latchberry-Signature` header and return the decoded event.
     *
     * @param string $rawBody The body exactly as received (file_get_contents('php://input')).
     * @param int $tolerance Max timestamp age in seconds (replay protection); 0 disables.
     * @return array<string,mixed>
     * @throws LatchberryException BAD_WEBHOOK_SIGNATURE
     */
    public static function verify(string $secret, ?string $header, string $rawBody, int $tolerance = 300, ?float $now = null): array
    {
        if ($header === null || $header === '') {
            throw new LatchberryException('BAD_WEBHOOK_SIGNATURE', 'Missing Latchberry-Signature header.');
        }
        $t = null;
        $sigs = [];
        foreach (explode(',', $header) as $part) {
            $kv = explode('=', trim($part), 2);
            if (count($kv) !== 2) {
                continue;
            }
            if ($kv[0] === 't' && preg_match('/^\d+$/', $kv[1])) {
                $t = (int) $kv[1];
            } elseif ($kv[0] === 'v1') {
                $sigs[] = strtolower(trim($kv[1]));
            }
        }
        if ($t === null || !$sigs) {
            throw new LatchberryException('BAD_WEBHOOK_SIGNATURE', 'Malformed Latchberry-Signature header.');
        }
        $expected = hash_hmac('sha256', $t . '.' . $rawBody, $secret);
        $ok = false;
        foreach ($sigs as $s) {
            if (hash_equals($expected, $s)) {
                $ok = true;
            }
        }
        if (!$ok) {
            throw new LatchberryException('BAD_WEBHOOK_SIGNATURE', 'Webhook signature does not match.');
        }
        if ($tolerance > 0 && abs(($now ?? microtime(true)) - $t) > $tolerance) {
            throw new LatchberryException('BAD_WEBHOOK_SIGNATURE', 'Webhook timestamp is outside the tolerance window.');
        }
        $event = json_decode($rawBody, true);
        if (!is_array($event)) {
            throw new LatchberryException('BAD_WEBHOOK_SIGNATURE', 'Webhook body is not JSON.');
        }
        return $event;
    }
}
