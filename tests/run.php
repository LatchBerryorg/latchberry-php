<?php
// Latchberry PHP SDK tests: shared vectors, RFC 8032, lease cache, a signed mock flow, webhooks.
//   php tests/run.php            (offline, no network)
//   php tests/run.php --live --fp=<fp>  (+ live API checks against the public test product)
declare(strict_types=1);

require __DIR__ . '/../src/autoload.php';

use Latchberry\Envelope;
use Latchberry\Latchberry;
use Latchberry\LatchberryAdmin;
use Latchberry\LatchberryException;
use Latchberry\Webhooks;

$results = [];
function check(string $name, callable $fn): void
{
    global $results;
    try {
        $err = $fn();
    } catch (\Throwable $e) {
        $err = 'exception ' . get_class($e) . ': ' . $e->getMessage();
    }
    $results[] = [$name, $err];
}
function expectCode(callable $fn, string $code): ?string
{
    try {
        $fn();
    } catch (LatchberryException $e) {
        return $e->errorCode === $code ? null : "raised {$e->errorCode}, expected $code";
    }
    return "did not raise $code";
}

$v = json_decode((string) file_get_contents(__DIR__ . '/vectors.json'), true);
$now = Envelope::parseTime($v['now']);

// ---- shared vectors
$lb = new Latchberry(['product' => $v['product'], 'publicKey' => $v['public_key'], 'cacheDir' => false,
    'autoFingerprint' => false, 'clock' => function () use ($now) { return $now; }]);
foreach ($v['cases'] as $case) {
    check('vector ' . $case['name'], function () use ($lb, $case) {
        $exp = $case['expect'];
        try {
            if (isset($case['offline'])) {
                $r = $lb->verifyOffline($case['offline'], $case['fingerprint'] ?? null);
            } else {
                $r = $lb->verifyEnvelope($case['envelope'], $case['nonce'] ?? null, $case['fingerprint'] ?? null);
            }
        } catch (LatchberryException $e) {
            if (($exp['verified'] ?? null) === false && $e->errorCode === $exp['error']) {
                return null;
            }
            return "raised {$e->errorCode}, expected " . json_encode($exp);
        }
        if (($exp['verified'] ?? null) === false) {
            return 'verified, expected error ' . $exp['error'];
        }
        if ($r->valid !== $exp['valid'] || $r->code !== $exp['code']) {
            return "got valid=" . var_export($r->valid, true) . " code={$r->code}";
        }
        if (isset($exp['detail']) && $r->detail !== $exp['detail']) {
            return "detail {$r->detail} != {$exp['detail']}";
        }
        return null;
    });
}

// ---- RFC 8032 test 1
$pk = hex2bin('d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a');
$sig = hex2bin('e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b');
check('rfc8032 test 1', function () use ($pk, $sig) { return Envelope::ed25519Verify($pk, '', $sig) ? null : 'rejected'; });
check('rfc8032 test 1 flipped', function () use ($pk, $sig) { return Envelope::ed25519Verify($pk, 'x', $sig) ? 'accepted' : null; });
check('clock skew rejected', function () use ($v) {
    $early = Envelope::parseTime('2026-12-11T11:50:00Z');
    $lb2 = new Latchberry(['product' => $v['product'], 'publicKey' => $v['public_key'], 'cacheDir' => false, 'autoFingerprint' => false,
        'clock' => function () use ($early) { return $early; }]);
    return expectCode(function () use ($lb2, $v) { $lb2->verifyEnvelope($v['cases'][0]['envelope'], $v['cases'][0]['nonce']); }, 'CLOCK_SKEW');
});

// ---- lease cache (network simulated as unreachable)
$unreachable = function () { throw new LatchberryException('NETWORK_ERROR', 'simulated: server unreachable'); };
$tmp = sys_get_temp_dir() . '/lb_php_selftest_' . bin2hex(random_bytes(4));
$clock = ['now' => Envelope::parseTime('2026-12-11T12:01:00Z')];
$key = 'ABCD-EFGH-JKLM-NPQR';
$env = json_encode($v['cases'][0]['envelope']);
$lbc = new Latchberry(['product' => $v['product'], 'publicKey' => $v['public_key'], 'cacheDir' => $tmp, 'autoFingerprint' => false,
    'clock' => function () use (&$clock) { return $clock['now']; }, 'transport' => $unreachable]);
$lbc->seedCache($key, 'last', $env);
check('lease: cache file name matches python/js', function () use ($lbc, $tmp, $key, $v) {
    $expect = 'lb_' . substr(hash('sha256', $v['product'] . '|' . $key), 0, 40) . '.json';
    return is_file($tmp . '/' . $expect) ? null : 'missing ' . $expect;
});
check('lease: cached before recheck_after', function () use ($lbc, $key) {
    $r = $lbc->validate($key, 'a3f1c2');
    return ($r->valid && $r->cached && !$r->offline) ? null : json_encode($r->toArray());
});
check('lease: offline fallback within lease', function () use ($lbc, $key, &$clock) {
    $clock['now'] = Envelope::parseTime('2026-12-13T00:00:00Z');
    $r = $lbc->validate($key, 'a3f1c2');
    return ($r->valid && $r->offline) ? null : json_encode($r->toArray());
});
check('lease: LEASE_EXPIRED after lease', function () use ($lbc, $key, &$clock) {
    $clock['now'] = Envelope::parseTime('2026-12-15T00:00:00Z');
    $r = $lbc->validate($key, 'a3f1c2');
    return (!$r->valid && $r->code === 'LEASE_EXPIRED' && $r->offline) ? null : json_encode($r->toArray());
});
check('lease: other fingerprint ignored', function () use ($lbc, $key, &$clock) {
    $clock['now'] = Envelope::parseTime('2026-12-13T00:00:00Z');
    return expectCode(function () use ($lbc, $key) { $lbc->validate($key, 'other-device'); }, 'NETWORK_ERROR');
});
check('lease: tampered cache ignored', function () use ($lbc, $key, &$clock, $v) {
    $clock['now'] = Envelope::parseTime('2026-12-13T00:00:00Z');
    $lbc->clearCache($key);
    $lbc->seedCache($key, 'last', json_encode($v['cases'][1]['envelope']));
    return expectCode(function () use ($lbc, $key) { $lbc->validate($key, 'a3f1c2'); }, 'NETWORK_ERROR');
});
check('lease: HTTP 429 and 503 fall back to cache', function () use ($v, $key, $env) {
    $t = Envelope::parseTime('2026-12-13T00:00:00Z');
    foreach ([429, 503] as $code) {
        $lb3 = new Latchberry(['product' => $v['product'], 'publicKey' => $v['public_key'], 'cacheDir' => false, 'autoFingerprint' => false,
            'clock' => function () use ($t) { return $t; },
            'transport' => function () use ($code) { return [$code, '{"error":{"code":"x","message":"busy"}}']; }]);
        $lb3->seedCache($key, 'last', $env);
        $r = $lb3->validate($key, 'a3f1c2');
        if (!$r->valid || !$r->offline) {
            return "HTTP $code: " . json_encode($r->toArray());
        }
    }
    return null;
});
check('lease: HTTP 400 is not a network fallback', function () use ($v, $key, $env) {
    $t = Envelope::parseTime('2026-12-13T00:00:00Z');
    $lb3 = new Latchberry(['product' => $v['product'], 'publicKey' => $v['public_key'], 'cacheDir' => false, 'autoFingerprint' => false,
        'clock' => function () use ($t) { return $t; },
        'transport' => function () { return [400, '{"error":{"code":"invalid_request","message":"bad","field":"key"}}']; }]);
    $lb3->seedCache($key, 'last', $env);
    return expectCode(function () use ($lb3, $key) { $lb3->validate($key, 'a3f1c2'); }, 'invalid_request');
});

// ---- signed mock server (signs with the vector seed, echoes the nonce)
$seed = hex2bin($v['seed_hex']);
$kp = sodium_crypto_sign_seed_keypair($seed);
$sk = sodium_crypto_sign_secretkey($kp);
$evil = sodium_crypto_sign_secretkey(sodium_crypto_sign_keypair());
$state = ['mode' => 'normal', 'calls' => 0, 'status' => 'active', 'machines' => []];
$mock = function (string $method, string $url, ?array $body, array $headers, float $timeout) use (&$state, $sk, $evil) {
    $state['calls']++;
    if ($state['mode'] === 'down') {
        throw new LatchberryException('NETWORK_ERROR', 'mock down');
    }
    $action = substr($url, strrpos($url, '/') + 1);
    $issued = time();
    $fp = $body['fingerprint'] ?? null;
    if ($action === 'activate' && $fp) { $state['machines'][$fp] = true; }
    if ($action === 'deactivate' && $fp) { unset($state['machines'][$fp]); }
    $valid = $state['status'] === 'active' && ($action === 'deactivate' || isset($state['machines'][$fp]));
    $code = $state['status'] !== 'active' ? strtoupper($state['status']) : ($valid ? 'VALID' : 'NOT_ACTIVATED');
    $types = ['validate' => 'validation', 'activate' => 'activation', 'deactivate' => 'deactivation', 'heartbeat' => 'heartbeat', 'checkout' => 'lease'];
    $lease = $action === 'checkout' ? $issued + (int) ($body['ttl'] ?? 3600) : $issued + 72 * 3600;
    $p = ['v' => 1, 'type' => $types[$action] ?? 'validation', 'valid' => $valid, 'code' => $code, 'detail' => 'mock',
        'product' => $state['mode'] === 'wrongproduct' ? 'prod_OTHER' : $body['product'],
        'nonce' => $state['mode'] === 'replay' ? 'deadbeef' : $body['nonce'], 'fingerprint' => $fp,
        'issued_at' => gmdate('Y-m-d\TH:i:s.000\Z', $issued), 'lease_expires_at' => gmdate('Y-m-d\TH:i:s.000\Z', $lease),
        'recheck_after' => gmdate('Y-m-d\TH:i:s.000\Z', $issued + 6 * 3600),
        'license' => ['id' => 'lic_M', 'key' => $body['key'], 'status' => $state['status'], 'entitlements' => ['pro'], 'metadata' => new \stdClass()],
        'machine' => null];
    $bytes = json_encode($p, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
    $signKey = $state['mode'] === 'badsig' ? $evil : $sk;
    $envOut = ['alg' => 'ed25519', 'kid' => 'prod_TEST01:1', 'payload' => base64_encode($bytes),
        'signature' => base64_encode(sodium_crypto_sign_detached($bytes, $signKey)), 'data' => $p];
    return [200, json_encode($envOut, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE)];
};
$tmp2 = sys_get_temp_dir() . '/lb_php_flow_' . bin2hex(random_bytes(4));
$lbm = new Latchberry(['product' => 'prod_TEST01', 'publicKey' => $v['public_key'], 'cacheDir' => $tmp2, 'transport' => $mock, 'version' => '2.1.0']);
$mk = 'MOCK-AAAA-BBBB-CCCC';
check('flow: fingerprint is 64 hex', function () use ($lbm) { return preg_match('/^[0-9a-f]{64}$/', $lbm->fingerprint()) ? null : $lbm->fingerprint(); });
check('flow: validate before activation = NOT_ACTIVATED', function () use ($lbm, $mk) {
    $r = $lbm->validate($mk); return (!$r->valid && $r->code === 'NOT_ACTIVATED') ? null : $r->code;
});
check('flow: activate', function () use ($lbm, $mk) { $r = $lbm->activate($mk); return $r->valid && $r->has('pro') ? null : $r->code; });
check('flow: validate uses cache (no call)', function () use ($lbm, $mk, &$state) {
    $n = $state['calls']; $r = $lbm->validate($mk);
    return ($r->valid && $r->cached && $state['calls'] === $n) ? null : 'calls ' . ($state['calls'] - $n);
});
check('flow: force validate hits server', function () use ($lbm, $mk, &$state) {
    $n = $state['calls']; $r = $lbm->validate($mk, null, null, true);
    return ($r->valid && !$r->cached && $state['calls'] === $n + 1) ? null : 'bad';
});
check('flow: heartbeat + checkout', function () use ($lbm, $mk) {
    $h = $lbm->heartbeat($mk); $c = $lbm->checkout($mk, 7200);
    return ($h->valid && $c->valid && $c->type() === 'lease') ? null : 'bad';
});
check('flow: server down -> offline from cache', function () use ($lbm, $mk, &$state) {
    $state['mode'] = 'down'; $r = $lbm->validate($mk, null, null, true); $state['mode'] = 'normal';
    return ($r->valid && $r->offline) ? null : json_encode($r->toArray());
});
foreach (['badsig' => 'BAD_SIGNATURE', 'replay' => 'NONCE_MISMATCH', 'wrongproduct' => 'PRODUCT_MISMATCH'] as $mode => $code) {
    check("flow: forged answer ($mode) rejected", function () use ($lbm, $mk, &$state, $mode, $code) {
        $state['mode'] = $mode;
        $e = expectCode(function () use ($lbm, $mk) { $lbm->validate($mk, null, null, true); }, $code);
        $state['mode'] = 'normal';
        return $e;
    });
}
check('flow: negative answer clears cache', function () use ($lbm, $mk, &$state) {
    $state['status'] = 'suspended';
    $r = $lbm->validate($mk, null, null, true);
    $state['status'] = 'active';
    return (!$r->valid && $r->code === 'SUSPENDED' && count($lbm->cached($mk)) === 0) ? null : 'cache kept';
});
check('flow: deactivate', function () use ($lbm, $mk) {
    $lbm->activate($mk); $r = $lbm->deactivate($mk);
    return count($lbm->cached($mk)) === 0 ? null : 'cache kept';
});

// ---- admin request shape
check('admin: create + list shape', function () {
    $seen = [];
    $t = function ($m, $url, $body, $h) use (&$seen) {
        $seen[] = [$m, $url, $body, $h['Authorization'] ?? null];
        if ($m === 'GET') { return [200, '{"data":[{"id":"lic_1","key":"K"}],"next_cursor":null}']; }
        return [200, '{"data":{"id":"lic_1","key":"AAAA-BBBB-CCCC-DDDD"}}'];
    };
    $a = new LatchberryAdmin('lb_test_sk_x', 'https://example.test/v1', 5.0, $t);
    $lic = $a->licenses->create(['product' => 'prod_1', 'customer_email' => 'b@example.com', 'send_email' => true]);
    $page = $a->licenses->list(['product' => 'prod_1', 'status' => 'active']);
    if ($lic['key'] !== 'AAAA-BBBB-CCCC-DDDD' || count($page) !== 1 || $page->nextCursor !== null) { return 'bad results'; }
    if ($seen[0][1] !== 'https://example.test/v1/licenses' || $seen[0][2]['send_email'] !== true || $seen[0][3] !== 'Bearer lb_test_sk_x') { return json_encode($seen[0]); }
    if (strpos($seen[1][1], '/licenses?product=prod_1&status=active&limit=50') === false) { return $seen[1][1]; }
    return $a->isTestMode() ? null : 'test mode';
});
check('admin: API error mapped', function () {
    $a = new LatchberryAdmin('lb_test_sk_x', 'https://example.test/v1', 5.0, function () { return [404, '{"error":{"code":"not_found","message":"No such license"}}']; });
    return expectCode(function () use ($a) { $a->licenses->get('nope'); }, 'not_found');
});
check('admin: publishable key refused', function () {
    try { new LatchberryAdmin('lb_live_pk_x'); } catch (\InvalidArgumentException $e) { return null; }
    return 'accepted';
});

// ---- webhooks
$body = '{"id":"evt_1","type":"license.created","created_at":"2026-12-11T12:00:00.000Z","data":{}}';
$hdr = Webhooks::sign('whsec_test', $body, 1765454400);
check('webhook: valid', function () use ($body, $hdr) { return Webhooks::verify('whsec_test', $hdr, $body, 300, 1765454410)['type'] === 'license.created' ? null : 'wrong'; });
check('webhook: tampered body', function () use ($body, $hdr) { return expectCode(function () use ($body, $hdr) { Webhooks::verify('whsec_test', $hdr, str_replace('created"', 'revoked"', $body), 300, 1765454410); }, 'BAD_WEBHOOK_SIGNATURE'); });
check('webhook: stale timestamp', function () use ($body, $hdr) { return expectCode(function () use ($body, $hdr) { Webhooks::verify('whsec_test', $hdr, $body, 300, 1765454400 + 3600); }, 'BAD_WEBHOOK_SIGNATURE'); });
check('webhook: missing header', function () use ($body) { return expectCode(function () use ($body) { Webhooks::verify('whsec_test', '', $body, 300, 1765454410); }, 'BAD_WEBHOOK_SIGNATURE'); });
check('webhook: matches python HMAC', function () use ($body) {
    return Webhooks::sign('whsec_test', $body, 1765454400) === 't=1765454400,v1=' . hash_hmac('sha256', '1765454400.' . $body, 'whsec_test') ? null : 'mismatch';
});

// ---- 1.0.1: edge default + one-retry origin fallback, against two real mock servers
// (sdks/js/test/mock-server.mjs, needs Node 18+; path override: LB_MOCK_SERVER).
check('fallback defaults: edge primary, origin fallback (no network)', function () use ($v) {
    $d = new Latchberry(['product' => 'prod_TEST01', 'publicKey' => $v['public_key'], 'cacheDir' => false]);
    $c = new Latchberry(['product' => 'prod_TEST01', 'publicKey' => $v['public_key'], 'cacheDir' => false, 'apiBase' => 'https://x.example/v1']);
    $off = new Latchberry(['product' => 'prod_TEST01', 'publicKey' => $v['public_key'], 'cacheDir' => false, 'fallbackApiBase' => '']);
    $offNull = new Latchberry(['product' => 'prod_TEST01', 'publicKey' => $v['public_key'], 'cacheDir' => false, 'fallbackApiBase' => null]);
    $both = new Latchberry(['product' => 'prod_TEST01', 'publicKey' => $v['public_key'], 'cacheDir' => false, 'apiBase' => 'https://x.example/v1', 'fallbackApiBase' => 'https://y.example/v1/']);
    $admin = new LatchberryAdmin('lb_test_sk_x');
    $ok = $d->apiBase === 'https://latchberry-edge.latchberry.workers.dev/v1' && $d->fallbackApiBase === 'https://latchberry.vercel.app/v1'
        && $c->fallbackApiBase === null && $c->apiBase === 'https://x.example/v1'
        && $off->fallbackApiBase === null && $offNull->fallbackApiBase === null && $off->apiBase === Latchberry::DEFAULT_API_BASE
        && $both->fallbackApiBase === 'https://y.example/v1' && $admin->apiBase === Latchberry::ORIGIN_API_BASE
        && Latchberry::VERSION === '1.0.1' && \Latchberry\Http::USER_AGENT === 'latchberry-php/1.0.1';
    return $ok ? null : json_encode([$d->apiBase, $d->fallbackApiBase, $c->fallbackApiBase, $off->fallbackApiBase, $admin->apiBase]);
});

$mockPath = getenv('LB_MOCK_SERVER') ?: __DIR__ . '/../../js/test/mock-server.mjs';
/** @return array{0:resource,1:string} */
function startMock(string $path): array
{
    $proc = proc_open(['node', $path], [1 => ['pipe', 'w'], 2 => ['file', '/dev/null', 'w']], $pipes);
    $line = (string) fgets($pipes[1]);
    if (strpos($line, 'LISTENING ') !== 0) { throw new \RuntimeException('mock server: ' . $line); }
    return [$proc, 'http://127.0.0.1:' . trim(substr($line, 10)) . '/v1'];
}
function mockControl(string $base, string $mode): void
{
    \Latchberry\Http::request('POST', str_replace('/v1', '/__control', $base), ['mode' => $mode], [], 5.0);
}
function mockHits(string $base): int
{
    [, $t] = \Latchberry\Http::request('GET', str_replace('/v1', '/__state', $base), null, [], 5.0);
    return (int) json_decode($t, true)['hits'];
}
if (!is_file($mockPath) || !function_exists('proc_open')) {
    check('fallback: mock servers available', function () use ($mockPath) { return "mock server not found at $mockPath (set LB_MOCK_SERVER)"; });
} else {
    [$procA, $good] = startMock($mockPath); // the fallback: knows the license
    [$procB, $bad] = startMock($mockPath);  // the failing primary
    $pk = $v['public_key'];
    $fbFp = 'fb-device-php-1';
    $fbKey = 'FBCK-0000-0000-0001';
    $fbClient = function (string $primary) use ($pk, $good) {
        return new Latchberry(['product' => 'prod_TEST01', 'publicKey' => $pk, 'cacheDir' => false, 'apiBase' => $primary,
            'fallbackApiBase' => $good, 'timeout' => 3.0, 'autoFingerprint' => false]);
    };
    $delta = function (callable $fn) use ($good, $bad) {
        $b0 = mockHits($bad); $g0 = mockHits($good);
        $r = $fn();
        return [$r, mockHits($bad) - $b0, mockHits($good) - $g0];
    };
    check('fallback: setup (license + device on the fallback server)', function () use ($good, $pk, $fbKey, $fbFp) {
        (new LatchberryAdmin('lb_test_sk_mock', $good))->licenses->create(['product' => 'prod_TEST01', 'key' => $fbKey]);
        $lb = new Latchberry(['product' => 'prod_TEST01', 'publicKey' => $pk, 'cacheDir' => false, 'apiBase' => $good]);
        return $lb->activate($fbKey, $fbFp)->valid ? null : 'activate failed';
    });
    foreach (['ratelimit' => 'fallback_on_429', 'down' => 'fallback_on_503'] as $mode => $name) {
        check($name, function () use ($mode, $bad, $fbClient, $delta, $fbKey, $fbFp) {
            mockControl($bad, $mode);
            [$r, $db, $dg] = $delta(function () use ($fbClient, $bad, $fbKey, $fbFp) { return $fbClient($bad)->validate($fbKey, $fbFp, null, true); });
            return ($r->valid && !$r->offline && $db === 1 && $dg === 1) ? null : "{$r->code} hits $db/$dg";
        });
    }
    check('fallback_on_refused', function () use ($fbClient, $good, $fbKey, $fbFp) {
        $g0 = mockHits($good);
        $r = $fbClient('http://127.0.0.1:9/v1')->validate($fbKey, $fbFp, null, true);
        $dg = mockHits($good) - $g0;
        return ($r->valid && !$r->offline && $dg === 1) ? null : "{$r->code} fallback hits $dg";
    });
    check('fallback: activate/heartbeat/checkout/ping also fall back', function () use ($fbClient, $bad, $delta, $fbKey, $fbFp) {
        mockControl($bad, 'down');
        $c = $fbClient($bad);
        [$ok, $db, $dg] = $delta(function () use ($c, $fbKey, $fbFp) {
            return $c->activate($fbKey, $fbFp)->valid && $c->heartbeat($fbKey, $fbFp)->type() === 'heartbeat'
                && $c->checkout($fbKey, 3600, $fbFp)->valid && !empty($c->ping()['ok']);
        });
        return ($ok && $db === 4 && $dg === 4) ? null : "ok=$ok hits $db/$dg";
    });
    foreach (['notfound' => 'not_found', 'badreq' => 'invalid_request'] as $mode => $code) {
        check("no_fallback_on_4xx ($mode)", function () use ($mode, $code, $bad, $good, $fbClient, $fbKey, $fbFp) {
            mockControl($bad, $mode);
            $g0 = mockHits($good);
            $e = expectCode(function () use ($fbClient, $bad, $fbKey, $fbFp) { $fbClient($bad)->validate($fbKey, $fbFp, null, true); }, $code);
            $dg = mockHits($good) - $g0;
            return $e ?? ($dg === 0 ? null : "fallback hits $dg");
        });
    }
    check('no_fallback_when_api_base_set', function () use ($bad, $good, $pk, $fbKey, $fbFp) {
        mockControl($bad, 'down');
        $c = new Latchberry(['product' => 'prod_TEST01', 'publicKey' => $pk, 'cacheDir' => false, 'apiBase' => $bad]);
        if ($c->fallbackApiBase !== null) { return 'fallback configured'; }
        $g0 = mockHits($good);
        try {
            $c->validate($fbKey, $fbFp, null, true);
            return 'no error';
        } catch (LatchberryException $e) {
            $dg = mockHits($good) - $g0;
            return ($e->isNetwork() && $dg === 0) ? null : "{$e->errorCode} fallback hits $dg";
        }
    });
    check('both_down_uses_lease', function () use ($bad, $good, $fbClient, $fbKey, $fbFp) {
        mockControl($bad, 'down');
        $c = $fbClient($bad);
        $first = $c->validate($fbKey, $fbFp, null, true);
        mockControl($good, 'down');
        $r = $c->validate($fbKey, $fbFp, null, true);
        mockControl($good, 'normal');
        return ($first->valid && !$first->offline && $r->valid && $r->offline) ? null : "{$first->code} / {$r->code}";
    });
    proc_terminate($procA);
    proc_terminate($procB);
}

// ---- live API (optional): default settings (edge first), single calls, no activation.
//   php tests/run.php --live --fp=<already activated test fingerprint>
if (in_array('--live', $argv, true)) {
    $fp = '';
    foreach ($argv as $a) { if (strpos($a, '--fp=') === 0) { $fp = substr($a, 5); } }
    $seenUrls = [];
    $rec = function ($m, $u, $b, $h, $t) use (&$seenUrls) { $r = \Latchberry\Http::request($m, $u, $b, $h, $t); $seenUrls[] = "$r[0] $m $u"; return $r; };
    $live = new Latchberry(['product' => 'prod_zN5WnJXf94', 'publicKey' => '0sYNXlXaHI4h++GEGLJauvOsMMCWCPLVTpxOm+PMOlA=', 'cacheDir' => false, 'autoFingerprint' => false, 'transport' => $rec]);
    check('live: defaults are edge + origin fallback', function () use ($live) {
        return ($live->apiBase === Latchberry::DEFAULT_API_BASE && $live->fallbackApiBase === Latchberry::ORIGIN_API_BASE) ? null : $live->apiBase;
    });
    check('live: validate test fingerprint = VALID', function () use ($live, $fp) {
        $r = $live->validate('EMHL-U5XW-S62X-TP3M', $fp, null, true);
        return ($r->valid && !$r->offline) ? null : $r->code . ' ' . $r->detail;
    });
    check('live: validate without fingerprint = signed NOT_ACTIVATED', function () use ($live) {
        $r = $live->validate('EMHL-U5XW-S62X-TP3M', '', null, true);
        return (!$r->valid && $r->code === 'NOT_ACTIVATED' && $r->license['key'] === 'EMHL-U5XW-S62X-TP3M') ? null : json_encode($r->toArray());
    });
    register_shutdown_function(function () use (&$seenUrls) { foreach ($seenUrls as $u) { echo "  request: $u\n"; } });
}

$failed = 0;
foreach ($results as [$name, $err]) {
    echo ($err === null ? 'PASS ' : 'FAIL ') . $name . ($err === null ? '' : ": $err") . "\n";
    if ($err !== null) { $failed++; }
}
echo "\n" . (count($results) - $failed) . '/' . count($results) . ' passed (PHP ' . PHP_VERSION . ', curl ' . (function_exists('curl_init') ? 'yes' : 'no') . ")\n";
exit($failed ? 1 : 0);
