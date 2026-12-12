<?php

declare(strict_types=1);

namespace Latchberry;

/**
 * Every SDK error. `$e->code` (getErrorCode()) is a stable machine-readable string.
 *
 * SDK-side codes are upper case: BAD_SIGNATURE, NONCE_MISMATCH, PRODUCT_MISMATCH,
 * FINGERPRINT_MISMATCH, CLOCK_SKEW, BAD_RESPONSE, NETWORK_ERROR, BAD_WEBHOOK_SIGNATURE.
 * Server API errors keep the server's lower case codes (unauthorized, not_found,
 * invalid_request, rate_limited, plan_limit, server_error ...).
 */
class LatchberryException extends \RuntimeException
{
    /** @var string */
    public $errorCode;
    /** @var int|null */
    public $status;
    /** @var string|null */
    public $field;
    /** @var mixed */
    public $body;

    /**
     * @param mixed $body
     */
    public function __construct(string $errorCode, string $message = '', ?int $status = null, ?string $field = null, $body = null)
    {
        parent::__construct($message !== '' ? "[$errorCode] $message" : $errorCode);
        $this->errorCode = $errorCode;
        $this->status = $status;
        $this->field = $field;
        $this->body = $body;
    }

    public function getErrorCode(): string
    {
        return $this->errorCode;
    }

    /** True for "signature / binding" failures (the answer must not be trusted). */
    public function isSignatureError(): bool
    {
        return in_array($this->errorCode, ['BAD_SIGNATURE', 'NONCE_MISMATCH', 'PRODUCT_MISMATCH', 'FINGERPRINT_MISMATCH', 'CLOCK_SKEW'], true);
    }

    /**
     * True when the server could not be reached or was temporarily failing
     * (connection error, timeout, HTTP 429 or 5xx). The client falls back to the
     * cached lease only for these.
     */
    public function isNetwork(): bool
    {
        return $this->errorCode === 'NETWORK_ERROR' || $this->status === 429 || ($this->status ?? 0) >= 500;
    }
}
