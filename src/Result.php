<?php

declare(strict_types=1);

namespace Latchberry;

/**
 * Outcome of a license call. License states (EXPIRED, SUSPENDED ...) are not
 * exceptions: they come back as `valid === false` with a `code`.
 */
final class Result
{
    /** @var bool */
    public $valid;
    /** @var string VALID, TRIAL, EXPIRED, LEASE_EXPIRED ... */
    public $code;
    /** @var string|null */
    public $detail;
    /** @var array<string,mixed>|null */
    public $license;
    /** @var array<string,mixed>|null */
    public $machine;
    /** @var array<string,mixed> The full verified payload. */
    public $payload;
    /** @var bool True when served from the cached lease because the server was unreachable. */
    public $offline;
    /** @var bool True when served from the local cache. */
    public $cached;
    /** @var string|null Raw signed envelope JSON (what gets cached / saved). */
    public $envelope;

    /**
     * @param array<string,mixed> $payload
     */
    public function __construct(array $payload, ?string $envelope = null, bool $offline = false, bool $cached = false, ?bool $valid = null, ?string $code = null, ?string $detail = null)
    {
        $this->payload = $payload;
        $this->valid = $valid === null ? !empty($payload['valid']) : $valid;
        $c = $code ?? ($payload['code'] ?? null);
        $this->code = (string) ($c !== null && $c !== '' ? $c : ($this->valid ? 'VALID' : 'UNKNOWN'));
        $this->detail = $detail ?? (isset($payload['detail']) ? (string) $payload['detail'] : null);
        $this->license = !empty($payload['license']) && is_array($payload['license']) ? $payload['license'] : null;
        $this->machine = !empty($payload['machine']) && is_array($payload['machine']) ? $payload['machine'] : null;
        $this->offline = $offline;
        $this->cached = $cached;
        $this->envelope = $envelope;
    }

    public function type(): ?string
    {
        return isset($this->payload['type']) ? (string) $this->payload['type'] : null;
    }

    /** @return string[] */
    public function entitlements(): array
    {
        $e = $this->license['entitlements'] ?? [];
        return is_array($e) ? array_values(array_map('strval', $e)) : [];
    }

    /** True if the license grants `$entitlement`. */
    public function has(string $entitlement): bool
    {
        return in_array($entitlement, $this->entitlements(), true);
    }

    /** Unix seconds (float) or null. */
    public function leaseExpiresAt(): ?float
    {
        return Envelope::parseTime($this->payload['lease_expires_at'] ?? null);
    }

    public function recheckAfter(): ?float
    {
        return Envelope::parseTime($this->payload['recheck_after'] ?? null);
    }

    public function expiresAt(): ?float
    {
        return Envelope::parseTime($this->license['expires_at'] ?? null);
    }

    /** @return array<string,mixed> */
    public function toArray(): array
    {
        return ['valid' => $this->valid, 'code' => $this->code, 'detail' => $this->detail, 'license' => $this->license,
            'machine' => $this->machine, 'offline' => $this->offline, 'cached' => $this->cached];
    }
}
