<?php

declare(strict_types=1);

namespace Latchberry;

/**
 * License client for one product: what you ship inside your app.
 *
 * ```php
 * $lb = new Latchberry\Latchberry(['product' => 'prod_...', 'publicKey' => '<base64 key>']);
 * $r = $lb->validate($key);
 * ```
 *
 * Options:
 *  - product (required)        Product id, e.g. "prod_8Kx2mQ".
 *  - publicKey (required)      Product Ed25519 public key (base64 from the dashboard). Pinned.
 *  - apiBase                   Default https://latchberry-edge.latchberry.workers.dev/v1 (the edge).
 *                              Setting it turns the automatic fallback off.
 *  - fallbackApiBase           Tried once when the primary fails with a network error, timeout,
 *                              HTTP 429 or 5xx. Default https://latchberry.vercel.app/v1 (the
 *                              origin) when apiBase is not set, else none. null or '' = off.
 *  - cacheDir                  Folder for the signed lease cache. null = per-user cache folder,
 *                              false = memory only.
 *  - timeout                   HTTP timeout in seconds (default 10).
 *  - publishableKey            Optional lb_live_pk_... sent as Bearer token.
 *  - version, platform         Sent with validate/activate.
 *  - autoFingerprint           Default true: calls use fingerprint() when none is passed.
 *                              Pass '' to a call to send none.
 *  - clock                     callable(): float unix seconds (tests).
 *  - transport                 callable($method, $url, ?array $body, array $headers, float $timeout): [int, string]
 */
class Latchberry
{
    /** Default client endpoint: the Cloudflare edge. */
    public const DEFAULT_API_BASE = 'https://latchberry-edge.latchberry.workers.dev/v1';
    /** The origin API (Vercel): the client's fallback and the admin client's default. */
    public const ORIGIN_API_BASE = 'https://latchberry.vercel.app/v1';
    public const VERSION = '1.0.1';

    /** @var string */
    public $product;
    /** @var string raw 32 bytes */
    public $publicKey;
    /** @var string */
    public $apiBase;
    /** @var string|null null = no fallback */
    public $fallbackApiBase;
    /** @var float */
    public $timeout;
    /** @var string|null */
    public $publishableKey;
    /** @var string|null */
    public $version;
    /** @var string */
    public $platform;
    /** @var bool */
    public $autoFingerprint;
    /** @var string|null */
    public $cacheDir;
    /** @var callable|null */
    private $clock;
    /** @var callable */
    private $transport;
    /** @var array<string,array<string,string>> */
    private $memory = [];

    /** @param array<string,mixed> $options */
    public function __construct(array $options)
    {
        if (empty($options['product'])) {
            throw new \InvalidArgumentException('product is required');
        }
        if (empty($options['publicKey'])) {
            throw new \InvalidArgumentException('publicKey is required');
        }
        $this->product = (string) $options['product'];
        $this->publicKey = Envelope::decodePublicKey((string) $options['publicKey']);
        $custom = isset($options['apiBase']) && $options['apiBase'] !== '';
        $this->apiBase = rtrim($custom ? (string) $options['apiBase'] : self::DEFAULT_API_BASE, '/');
        $fb = array_key_exists('fallbackApiBase', $options) ? $options['fallbackApiBase'] : ($custom ? null : self::ORIGIN_API_BASE);
        $this->fallbackApiBase = ($fb === null || $fb === '' || $fb === false) ? null : rtrim((string) $fb, '/');
        $this->timeout = (float) ($options['timeout'] ?? 10.0);
        $this->publishableKey = $options['publishableKey'] ?? null;
        $this->version = $options['version'] ?? null;
        $this->platform = (string) ($options['platform'] ?? strtolower(PHP_OS_FAMILY));
        $this->autoFingerprint = (bool) ($options['autoFingerprint'] ?? true);
        $this->clock = $options['clock'] ?? null;
        $this->transport = $options['transport'] ?? [Http::class, 'request'];
        $cd = array_key_exists('cacheDir', $options) ? $options['cacheDir'] : null;
        if ($cd === false) {
            $this->cacheDir = null;
        } elseif ($cd === null || $cd === true) {
            $this->cacheDir = self::defaultCacheDir();
        } else {
            $this->cacheDir = rtrim((string) $cd, '/\\');
        }
    }

    public static function defaultCacheDir(): string
    {
        if (PHP_OS_FAMILY === 'Windows') {
            $root = getenv('LOCALAPPDATA') ?: ((getenv('USERPROFILE') ?: '.') . '\\AppData\\Local');
            return $root . '\\Latchberry\\cache';
        }
        $home = getenv('HOME') ?: (function_exists('posix_getpwuid') ? (posix_getpwuid(posix_geteuid())['dir'] ?? '/tmp') : '/tmp');
        if (PHP_OS_FAMILY === 'Darwin') {
            return $home . '/Library/Caches/Latchberry';
        }
        $root = getenv('XDG_CACHE_HOME') ?: ($home . '/.cache');
        return $root . '/latchberry';
    }

    // ------------------------------------------------------------------ utils
    public function now(): float
    {
        return $this->clock ? (float) call_user_func($this->clock) : microtime(true);
    }

    /** sha256 hex of this machine's stable id, salted with the product id. */
    public function fingerprint(): string
    {
        return Fingerprint::fingerprint($this->product);
    }

    private function resolveFp(?string $fingerprint): ?string
    {
        if ($fingerprint === null) {
            return $this->autoFingerprint ? $this->fingerprint() : null;
        }
        return $fingerprint === '' ? null : $fingerprint;
    }

    /** @return array<string,string> */
    private function headers(): array
    {
        return $this->publishableKey ? ['Authorization' => 'Bearer ' . $this->publishableKey] : [];
    }

    /** @param array<string,mixed> $body */
    private function call(string $action, array $body, ?string $fingerprint): Result
    {
        $nonce = bin2hex(random_bytes(16));
        $payload = ['product' => $this->product, 'nonce' => $nonce];
        foreach ($body as $k => $v) {
            if ($v !== null) {
                $payload[$k] = $v;
            }
        }
        if ($fingerprint) {
            $payload['fingerprint'] = $fingerprint;
        }
        [$status, $text] = $this->send('POST', '/client/' . $action, $payload);
        if ($status !== 200) {
            Http::raiseForStatus((int) $status, (string) $text);
            throw new LatchberryException('BAD_RESPONSE', "Unexpected HTTP $status.", (int) $status);
        }
        $p = Envelope::verify((string) $text, $this->publicKey, $this->product, $nonce, $fingerprint, $this->now());
        return new Result($p, Envelope::strip((string) $text));
    }

    /**
     * @param array<string,mixed>|null $body
     * @return array{0:int,1:string}
     */
    private function send(string $method, string $path, ?array $body): array
    {
        return self::sendWithFallback($this->transport, $method, $this->apiBase, $this->fallbackApiBase, $path, $body, $this->headers(), $this->timeout);
    }

    /**
     * Send to $primary; on a network error, timeout, HTTP 429 or 5xx repeat the same request once
     * against $fallback (if any). Every other status is final.
     * @param array<string,mixed>|null $body
     * @param array<string,string> $headers
     * @return array{0:int,1:string}
     */
    public static function sendWithFallback(callable $transport, string $method, string $primary, ?string $fallback, string $path, ?array $body, array $headers, float $timeout): array
    {
        try {
            $res = call_user_func($transport, $method, $primary . $path, $body, $headers, $timeout);
        } catch (LatchberryException $e) {
            if ($fallback === null || $e->errorCode !== 'NETWORK_ERROR') {
                throw $e;
            }
            return call_user_func($transport, $method, $fallback . $path, $body, $headers, $timeout);
        }
        $status = (int) $res[0];
        if ($fallback !== null && ($status === 429 || $status >= 500)) {
            try {
                return call_user_func($transport, $method, $fallback . $path, $body, $headers, $timeout);
            } catch (LatchberryException $e) {
                if ($e->errorCode !== 'NETWORK_ERROR') {
                    throw $e;
                }
                return $res; // keep the primary's 429/5xx; the offline logic treats both the same way
            }
        }
        return $res;
    }

    // ------------------------------------------------------------------ cache
    public function cacheName(string $key): string
    {
        return 'lb_' . substr(hash('sha256', $this->product . '|' . $key), 0, 40) . '.json';
    }

    /** @return array<string,string> */
    private function readSlots(string $key): array
    {
        $name = $this->cacheName($key);
        if ($this->cacheDir === null) {
            return $this->memory[$name] ?? [];
        }
        $text = @file_get_contents($this->cacheDir . DIRECTORY_SEPARATOR . $name);
        if ($text === false) {
            return $this->memory[$name] ?? [];
        }
        $data = json_decode($text, true);
        $out = [];
        if (is_array($data) && isset($data['slots']) && is_array($data['slots'])) {
            foreach ($data['slots'] as $k => $v) {
                if (is_string($v)) {
                    $out[(string) $k] = $v;
                }
            }
        }
        return $out;
    }

    /** @param array<string,string> $slots */
    private function writeSlots(string $key, array $slots): void
    {
        $name = $this->cacheName($key);
        $this->memory[$name] = $slots;
        if ($this->cacheDir === null) {
            return;
        }
        $path = $this->cacheDir . DIRECTORY_SEPARATOR . $name;
        try {
            if (!$slots) {
                if (is_file($path)) {
                    @unlink($path);
                }
                return;
            }
            if (!is_dir($this->cacheDir)) {
                @mkdir($this->cacheDir, 0700, true);
            }
            $tmp = @tempnam($this->cacheDir, '.lb_');
            if ($tmp === false) {
                return;
            }
            if (@file_put_contents($tmp, json_encode(['v' => 1, 'slots' => (object) $slots], JSON_UNESCAPED_SLASHES)) === false || !@rename($tmp, $path)) {
                @unlink($tmp);
            }
        } catch (\Throwable $e) {
            // a read-only disk must never break licensing; the memory copy still works
        }
    }

    /** Test/advanced helper: store raw envelope JSON in a cache slot ("last" or "lease"). */
    public function seedCache(string $key, string $slot, string $envelopeJson): void
    {
        $slots = $this->readSlots($key);
        $slots[$slot] = $envelopeJson;
        $this->writeSlots($key, $slots);
    }

    private function store(string $key, Result $result): void
    {
        if ($result->envelope === null) {
            return;
        }
        if ($result->valid) {
            $slots = $this->readSlots($key);
            $slots[$result->type() === 'lease' ? 'lease' : 'last'] = $result->envelope;
            $this->writeSlots($key, $slots);
        } else {
            $this->clearCache($key); // definitive negative answer from the server
        }
    }

    /** Forget every cached lease for `$key`. */
    public function clearCache(string $key): void
    {
        $this->writeSlots($key, []);
    }

    /**
     * Cached results for `$key` that still pass signature verification, newest lease
     * expiry first. Tampered or foreign entries are dropped.
     * @return Result[]
     */
    public function cached(string $key, ?string $fingerprint = null): array
    {
        $fp = $this->resolveFp($fingerprint);
        $out = [];
        foreach ($this->readSlots($key) as $text) {
            try {
                $p = Envelope::verify($text, $this->publicKey, $this->product, null, $fp, null, false);
            } catch (LatchberryException $e) {
                continue;
            }
            $lk = $p['license']['key'] ?? null;
            if ($lk !== null && $lk !== $key) {
                continue;
            }
            $r = new Result($p, $text, false, true);
            $out[] = [$r->leaseExpiresAt() ?? INF, $r];
        }
        usort($out, function ($a, $b) {
            return $b[0] <=> $a[0];
        });
        return array_map(function ($t) {
            return $t[1];
        }, $out);
    }

    private function offline(string $key, ?string $fp, LatchberryException $err): Result
    {
        $now = $this->now();
        $good = array_values(array_filter($this->cached($key, $fp), function (Result $r) {
            return $r->valid;
        }));
        foreach ($good as $r) {
            $exp = $r->leaseExpiresAt();
            if ($exp === null || $now < $exp) {
                $r->offline = true;
                return $r;
            }
        }
        if ($good) {
            $r = $good[0];
            return new Result($r->payload, $r->envelope, true, true, false, 'LEASE_EXPIRED',
                'The server could not be reached and the offline lease has expired.');
        }
        throw $err;
    }

    // ---------------------------------------------------------------- public
    /**
     * Check a license. Uses the cached signed lease until its recheck_after (no network
     * call); if the server is unreachable and the lease has not expired, returns it with
     * offline = true. Signature failures throw (never silently "valid").
     */
    public function validate(string $key, ?string $fingerprint = null, ?string $version = null, bool $force = false): Result
    {
        $fp = $this->resolveFp($fingerprint);
        if (!$force) {
            $now = $this->now();
            foreach ($this->cached($key, $fp) as $r) {
                $ra = $r->recheckAfter();
                $exp = $r->leaseExpiresAt();
                if ($r->valid && $ra !== null && $now < $ra && ($exp === null || $now < $exp)) {
                    return $r;
                }
            }
        }
        try {
            $res = $this->call('validate', ['key' => $key, 'version' => $version ?? $this->version, 'platform' => $this->platform], $fp);
        } catch (LatchberryException $e) {
            if ($e->isNetwork()) {
                return $this->offline($key, $fp, $e);
            }
            throw $e;
        }
        $this->store($key, $res);
        return $res;
    }

    /**
     * Bind this device to the license (idempotent).
     * @param array<string,mixed>|null $meta
     */
    public function activate(string $key, ?string $fingerprint = null, ?string $name = null, ?string $version = null, ?array $meta = null): Result
    {
        $fp = $this->requireFp($fingerprint, 'activate');
        $res = $this->call('activate', ['key' => $key, 'name' => $name ?? (gethostname() ?: null), 'platform' => $this->platform,
            'version' => $version ?? $this->version, 'meta' => $meta === null ? null : (object) $meta], $fp);
        $this->store($key, $res);
        return $res;
    }

    /** Free this device's seat and forget the cached lease. */
    public function deactivate(string $key, ?string $fingerprint = null): Result
    {
        $fp = $this->requireFp($fingerprint, 'deactivate');
        $res = $this->call('deactivate', ['key' => $key], $fp);
        $this->clearCache($key);
        return $res;
    }

    /** Keep a floating lease alive. Call periodically while the app runs. */
    public function heartbeat(string $key, ?string $fingerprint = null): Result
    {
        $fp = $this->requireFp($fingerprint, 'heartbeat');
        $res = $this->call('heartbeat', ['key' => $key], $fp);
        $this->store($key, $res);
        return $res;
    }

    /** Check out an offline lease (ttl seconds, capped by the policy) and cache it. */
    public function checkout(string $key, ?int $ttl = null, ?string $fingerprint = null): Result
    {
        $fp = $this->requireFp($fingerprint, 'checkout');
        $res = $this->call('checkout', ['key' => $key, 'ttl' => $ttl], $fp);
        $this->store($key, $res);
        return $res;
    }

    /** Verify an offline license file (no network). Throws if tampered / foreign. */
    public function verifyOffline(string $fileText, ?string $fingerprint = null): Result
    {
        $p = Envelope::verify($fileText, $this->publicKey, $this->product, null, $fingerprint === '' ? null : $fingerprint, null, false);
        $r = new Result($p, $fileText);
        if ($r->valid) {
            $exp = $r->leaseExpiresAt();
            if ($exp !== null && $this->now() >= $exp) {
                return new Result($p, $fileText, false, false, false, 'LEASE_EXPIRED', 'This offline license file has expired.');
            }
        }
        return $r;
    }

    /**
     * Low-level: verify any signed envelope against the pinned key.
     * @param string|array<string,mixed> $envelope
     */
    public function verifyEnvelope($envelope, ?string $nonce = null, ?string $fingerprint = null): Result
    {
        $p = Envelope::verify($envelope, $this->publicKey, $this->product, $nonce, $fingerprint, $this->now());
        return new Result($p, is_string($envelope) ? $envelope : null);
    }

    /** GET /client/ping -> ['ok' => true, 'time' => ...] */
    public function ping(): array
    {
        [$status, $text] = $this->send('GET', '/client/ping', null);
        return (array) Http::raiseForStatus((int) $status, (string) $text);
    }

    /** Fetch a product's public key (tooling only: pin the key in your app). */
    public static function fetchPublicKey(string $product, ?string $apiBase = null, float $timeout = 10.0): string
    {
        $custom = $apiBase !== null && $apiBase !== '';
        [$status, $text] = self::sendWithFallback([Http::class, 'request'], 'GET', rtrim($custom ? $apiBase : self::DEFAULT_API_BASE, '/'),
            $custom ? null : self::ORIGIN_API_BASE, '/client/products/' . rawurlencode($product) . '/public-key', null, [], $timeout);
        $d = Http::raiseForStatus((int) $status, (string) $text);
        return (string) ($d['public_key'] ?? '');
    }

    private function requireFp(?string $fingerprint, string $what): string
    {
        $fp = $this->resolveFp($fingerprint);
        if (!$fp) {
            throw new \InvalidArgumentException("$what needs a fingerprint");
        }
        return $fp;
    }
}
