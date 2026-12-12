# Latchberry for PHP

Official PHP SDK for [Latchberry](https://latchberry.vercel.app) software licensing.
Activate and validate license keys, cache Ed25519-signed leases for offline use, verify
offline license files, issue and manage licenses from your backend, and verify webhooks.

- PHP 7.4 or newer (tested on 8.4). Windows, macOS, Linux.
- No Composer dependencies. Uses `ext-sodium` (bundled with PHP since 7.2) for Ed25519 and
  `ext-curl` when present, falling back to PHP streams when it is not.
- MIT licensed.

## Install

Today, download it from our site:

```bash
curl -LO https://latchberry.vercel.app/sdk/php/latchberry-php-1.0.1.zip
unzip latchberry-php-1.0.1.zip -d vendor/latchberry
```

```php
require __DIR__ . '/vendor/latchberry/latchberry-php/src/autoload.php';
```

Or point Composer at the zip:

```json
{
  "repositories": [{ "type": "artifact", "url": "path/to/folder-containing-the-zip" }],
  "require": { "latchberry/latchberry": "^1.0" }
}
```

From [Packagist](https://packagist.org/packages/latchberry/latchberry):

```bash
composer require latchberry/latchberry
```

Check the install (runs the shared cross-SDK test vectors):

```bash
php vendor/latchberry/latchberry-php/tests/run.php
```

## Quickstart: inside your app

Get your **product id** and **public key** from the dashboard (Product → Signing key).
The public key is pinned in your app: answers signed by any other key are rejected.

```php
use Latchberry\Latchberry;
use Latchberry\LatchberryException;

$lb = new Latchberry([
    'product'   => 'prod_8Kx2mQ',
    'publicKey' => '<44-char base64 key from the dashboard>',
    'version'   => '2.1.0',                 // optional: your app version
]);

$result = $lb->activate($key);              // binds this machine (idempotent)
if (!$result->valid) {
    exit("License problem: {$result->code} - {$result->detail}\n");
}

// On every later start:
$result = $lb->validate($key);
if ($result->valid) {
    if ($result->has('pro')) {
        enable_pro_features();
    }
} else {
    echo $result->code, ' ', $result->detail;  // EXPIRED, SUSPENDED, REVOKED, NOT_ACTIVATED, LEASE_EXPIRED ...
}
```

`Result` properties: `valid`, `code`, `detail`, `license` (array), `machine` (array or null),
`payload` (the full verified payload), `offline`, `cached`, `envelope` (raw signed JSON);
methods `has($entitlement)`, `entitlements()`, `type()`, `expiresAt()`, `leaseExpiresAt()`,
`recheckAfter()` (unix seconds) and `toArray()`.

### Constructor options

| option | default | meaning |
|---|---|---|
| `product` | required | product id |
| `publicKey` | required | product public key (base64), pinned |
| `apiBase` | `https://latchberry-edge.latchberry.workers.dev/v1` (edge) | API root; setting it turns the automatic fallback off |
| `fallbackApiBase` | `https://latchberry.vercel.app/v1` (origin) when `apiBase` is not set | tried once on network error, timeout, HTTP 429 or 5xx; `null` or `''` = off |
| `cacheDir` | per-user cache folder | where signed leases are kept; `false` = memory only |
| `timeout` | `10` | HTTP timeout, seconds |
| `publishableKey` | null | optional `lb_live_pk_...` sent as Bearer token |
| `version`, `platform` | null, OS family | sent with validate / activate |
| `autoFingerprint` | `true` | use `fingerprint()` when a call gets no fingerprint (pass `''` to send none) |
| `clock` | `microtime(true)` | `callable(): float` for tests |
| `transport` | curl / streams | `callable($method, $url, ?array $body, array $headers, float $timeout): [int $status, string $body]` |

### Client methods

| Method | What it does |
|---|---|
| `fingerprint()` | sha256 hex of this machine's stable id, salted with the product id |
| `activate($key, $fingerprint = null, $name = null, $version = null, $meta = null)` | Bind this device |
| `validate($key, $fingerprint = null, $version = null, $force = false)` | Check the license (cache-aware) |
| `deactivate($key, $fingerprint = null)` | Free this device's seat and forget the cached lease |
| `heartbeat($key, $fingerprint = null)` | Keep a floating seat alive |
| `checkout($key, $ttl = null, $fingerprint = null)` | Take an offline lease of `$ttl` seconds and cache it |
| `verifyOffline($fileText, $fingerprint = null)` | Verify an offline license file, no network |
| `verifyEnvelope($envelope, $nonce = null, $fingerprint = null)` | Low-level envelope check |
| `cached($key)` / `clearCache($key)` | Inspect / forget cached leases |
| `ping()`, `Latchberry::fetchPublicKey($product)` | Helpers |

## Leases and offline use

Every server answer is a signed envelope with two times:

- `recheck_after` (default issued + 6 h): until then `validate()` returns the cached answer with no
  network call (`$result->cached === true`). `validate($key, null, null, true)` skips the cache.
- `lease_expires_at` (default issued + 72 h, the policy's offline grace): if the server cannot be
  reached (network error, timeout, HTTP 429 or 5xx), `validate()` returns the cached lease with
  `$result->offline === true` until this time, then `valid = false, code = "LEASE_EXPIRED"`.

### Edge endpoint and origin fallback

Client calls go to the Cloudflare edge (`Latchberry::DEFAULT_API_BASE`) by default. If that attempt
fails with a network error, a timeout, HTTP 429 or any 5xx, the SDK repeats the same request once
(same body and nonce) against the origin (`Latchberry::ORIGIN_API_BASE`). Any other status is
final. Only when both fail does the offline lease logic above run, so the worst case is twice the
timeout before the cached lease is used. Answers from either base are verified with the same pinned
key. `LatchberryAdmin` keeps using the origin with no fallback.

Cached leases live in `%LOCALAPPDATA%\Latchberry\cache`, `~/Library/Caches/Latchberry` or
`~/.cache/latchberry` (same files as the Python and JavaScript SDKs). Every entry is
re-verified when loaded, so editing the cache cannot unlock anything. A definitive negative
answer (suspended, revoked, expired ...) clears the cache at once.

For long trips offline: `$lb->checkout($key, 7 * 24 * 3600);`

## Offline license files

```php
$result = $lb->verifyOffline(file_get_contents('license.lic'), $lb->fingerprint());
echo $result->valid ? 'ok' : $result->code;   // LEASE_EXPIRED once the file's expiry has passed
```

## Server side: issue a license when someone pays

Use a **secret key** (`lb_live_sk_...`, or `lb_test_sk_...` for test mode). Never ship it in an app.

```php
use Latchberry\LatchberryAdmin;

$admin = new LatchberryAdmin(getenv('LATCHBERRY_SECRET_KEY'));

$lic = $admin->licenses->create([
    'product'        => 'prod_8Kx2mQ',
    'policy'         => 'pol_pro',              // optional
    'customer_email' => 'buyer@example.com',
    'customer_name'  => 'Sam',
    'metadata'       => ['order_id' => 'PAY-123'],
    'send_email'     => true,                   // Latchberry emails the key to the buyer
]);
echo $lic['key'];

$admin->licenses->suspend($lic['id']);
$admin->licenses->reinstate($lic['id']);
$admin->licenses->renew($lic['id'], 365);
$admin->licenses->revoke($lic['id']);           // refunds / chargebacks
foreach ($admin->licenses->iter(['product' => 'prod_8Kx2mQ', 'status' => 'active']) as $l) {
    echo $l['key'], "\n";
}
```

Resources: `licenses` (`create get list iter update suspend reinstate revoke renew resetMachines
offline send machines`), `products` (`list create get update delete`), `policies`
(`list create get update delete`), `customers` (`list create`), `machines` (`list delete`),
`webhookEndpoints` (`list create delete`), `events` (`list`), plus `me()` and
`request($method, $path, $body, $query)` for anything else. List calls return a `Page`
(iterable, countable, `->nextCursor`).

## Webhooks from Latchberry

```php
use Latchberry\Webhooks;
use Latchberry\LatchberryException;

try {
    $event = Webhooks::verify(getenv('LATCHBERRY_WEBHOOK_SECRET'),
        $_SERVER['HTTP_LATCHBERRY_SIGNATURE'] ?? null,
        file_get_contents('php://input'));     // the RAW body
} catch (LatchberryException $e) {
    http_response_code(400);
    exit;
}
if ($event['type'] === 'license.revoked') { /* ... */ }
http_response_code(204);
```

## Errors

Every error is a `Latchberry\LatchberryException` with a stable `->errorCode` (plus `->status`,
`->field`, `isSignatureError()`, `isNetwork()`):

| code | when |
|---|---|
| `BAD_SIGNATURE` | not signed by your product key |
| `NONCE_MISMATCH` | the answer was replayed |
| `PRODUCT_MISMATCH` | signed for another product |
| `FINGERPRINT_MISMATCH` | bound to another device |
| `CLOCK_SKEW` | answer issued more than 5 min in the future: the local clock is wrong |
| `NETWORK_ERROR` | server unreachable and no usable cached lease |
| `unauthorized`, `forbidden`, `not_found`, `invalid_request`, `conflict`, `rate_limited`, `plan_limit`, `server_error` | API errors |

License states are **not** exceptions: they come back as `$result->valid === false` with a
`code` such as `NOT_FOUND`, `EXPIRED`, `SUSPENDED`, `REVOKED`, `NOT_ACTIVATED`,
`TOO_MANY_MACHINES`, `VERSION_BLOCKED`, `COOLDOWN`, `FLOATING_FULL` or `LEASE_EXPIRED`.

## Fingerprints

`fingerprint()` = `sha256_hex(product_id . ":" . strtolower(machine_id))`, the same value every
Latchberry SDK computes on that machine. The machine id is the Windows `MachineGuid`, macOS
`IOPlatformUUID`, or Linux `/etc/machine-id`; it never leaves the device, only the salted hash.

## Testing

```bash
php tests/run.php                      # shared vectors, lease cache, signed mock flow, admin, webhooks,
                                       # fallback cases against two local mock servers (needs Node 18+)
php tests/run.php --live --fp=<fp>     # + live API checks with an already activated test fingerprint
```

The fallback cases use the JavaScript SDK's mock server (`sdks/js/test/mock-server.mjs`, override
the path with `LB_MOCK_SERVER`); without it they report one failure and the rest still run.

## Changelog

- **1.0.1**: Default endpoint is the Cloudflare edge; on 429/5xx/timeout/network error the SDK retries once against the origin before using the cached lease.
- **1.0.0**: First release.

MIT License.

## Source

https://github.com/LatchBerryorg/latchberry-php
