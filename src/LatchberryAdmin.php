<?php

declare(strict_types=1);

namespace Latchberry;

/**
 * Server-side client for the Latchberry REST API. Backend only: it holds your secret key.
 *
 * ```php
 * $admin = new Latchberry\LatchberryAdmin(getenv('LATCHBERRY_SECRET_KEY'));
 * $lic = $admin->licenses->create(['product' => 'prod_...', 'customer_email' => 'buyer@example.com', 'send_email' => true]);
 * echo $lic['key'];
 * ```
 */
class LatchberryAdmin
{
    /** @var string */
    public $secretKey;
    /** @var string */
    public $apiBase;
    /** @var float */
    public $timeout;
    /** @var callable */
    private $transport;

    /** @var Admin\Licenses */
    public $licenses;
    /** @var Admin\Products */
    public $products;
    /** @var Admin\Policies */
    public $policies;
    /** @var Admin\Customers */
    public $customers;
    /** @var Admin\Machines */
    public $machines;
    /** @var Admin\WebhookEndpoints */
    public $webhookEndpoints;
    /** @var Admin\Events */
    public $events;

    public function __construct(string $secretKey, string $apiBase = Latchberry::DEFAULT_API_BASE, float $timeout = 30.0, ?callable $transport = null)
    {
        if ($secretKey === '' || strpos($secretKey, '_pk_') !== false) {
            throw new \InvalidArgumentException('LatchberryAdmin needs a secret key (lb_live_sk_... or lb_test_sk_...)');
        }
        $this->secretKey = $secretKey;
        $this->apiBase = rtrim($apiBase ?: Latchberry::DEFAULT_API_BASE, '/');
        $this->timeout = $timeout;
        $this->transport = $transport ?? [Http::class, 'request'];
        $this->licenses = new Admin\Licenses($this);
        $this->products = new Admin\Products($this);
        $this->policies = new Admin\Policies($this);
        $this->customers = new Admin\Customers($this);
        $this->machines = new Admin\Machines($this);
        $this->webhookEndpoints = new Admin\WebhookEndpoints($this);
        $this->events = new Admin\Events($this);
    }

    public function isTestMode(): bool
    {
        return strpos($this->secretKey, 'lb_test_') === 0;
    }

    /**
     * @param array<string,mixed>|null $body
     * @param array<string,mixed>|null $query
     * @return mixed
     */
    public function raw(string $method, string $path, ?array $body = null, ?array $query = null)
    {
        $url = Http::buildUrl($this->apiBase, $path, $query);
        [$status, $text] = call_user_func($this->transport, $method, $url, $body, ['Authorization' => 'Bearer ' . $this->secretKey], $this->timeout);
        return Http::raiseForStatus((int) $status, (string) $text);
    }

    /**
     * Call any endpoint and return its `data` field.
     * @param array<string,mixed>|null $body
     * @param array<string,mixed>|null $query
     * @return mixed
     */
    public function request(string $method, string $path, ?array $body = null, ?array $query = null)
    {
        $res = $this->raw($method, $path, $body, $query);
        return is_array($res) && array_key_exists('data', $res) ? $res['data'] : $res;
    }

    /** @param array<string,mixed> $query */
    public function requestList(string $path, array $query = []): Admin\Page
    {
        $res = $this->raw('GET', $path, null, $query);
        if (is_array($res) && array_key_exists('data', $res)) {
            return new Admin\Page((array) $res['data'], $res['next_cursor'] ?? null);
        }
        return new Admin\Page((array) $res, null);
    }

    /** Workspace, plan and usage. @return array<string,mixed> */
    public function me(): array
    {
        return (array) $this->request('GET', '/me');
    }
}
