<?php

declare(strict_types=1);

namespace Latchberry\Admin;

use Latchberry\LatchberryAdmin;

/** A page of objects plus `nextCursor` (null on the last page). Iterable and countable. */
final class Page implements \IteratorAggregate, \Countable, \ArrayAccess
{
    /** @var array<int,mixed> */
    public $items;
    /** @var string|null */
    public $nextCursor;

    /** @param array<int,mixed> $items */
    public function __construct(array $items, ?string $nextCursor)
    {
        $this->items = array_values($items);
        $this->nextCursor = $nextCursor;
    }

    public function getIterator(): \Iterator
    {
        return new \ArrayIterator($this->items);
    }

    public function count(): int
    {
        return count($this->items);
    }

    public function offsetExists($offset): bool
    {
        return isset($this->items[$offset]);
    }

    #[\ReturnTypeWillChange]
    public function offsetGet($offset)
    {
        return $this->items[$offset];
    }

    public function offsetSet($offset, $value): void
    {
        throw new \LogicException('Page is read-only');
    }

    public function offsetUnset($offset): void
    {
        throw new \LogicException('Page is read-only');
    }
}

abstract class Resource
{
    /** @var LatchberryAdmin */
    protected $a;

    public function __construct(LatchberryAdmin $admin)
    {
        $this->a = $admin;
    }

    protected static function q(string $v): string
    {
        return rawurlencode($v);
    }

    /** @param array<string,mixed> $d @return array<string,mixed> */
    protected static function clean(array $d): array
    {
        return array_filter($d, function ($v) {
            return $v !== null;
        });
    }
}

final class Licenses extends Resource
{
    /**
     * Issue a license. Fields: product (required), policy, customer_email, customer_name,
     * key, expires_at, max_machines, entitlements, metadata, send_email.
     * Returns the license array including `key`.
     * @param array<string,mixed> $fields
     * @return array<string,mixed>
     */
    public function create(array $fields): array
    {
        if (empty($fields['product'])) {
            throw new \InvalidArgumentException('product is required');
        }
        $body = self::clean($fields);
        $body['send_email'] = !empty($fields['send_email']);
        if (isset($body['metadata']) && is_array($body['metadata'])) {
            $body['metadata'] = (object) $body['metadata'];
        }
        return (array) $this->a->request('POST', '/licenses', $body);
    }

    /** @return array<string,mixed> */
    public function get(string $idOrKey): array
    {
        return (array) $this->a->request('GET', '/licenses/' . self::q($idOrKey));
    }

    /** Filters: product, status, email, q, limit (default 50), cursor. @param array<string,mixed> $filters */
    public function list(array $filters = []): Page
    {
        return $this->a->requestList('/licenses', $filters + ['limit' => 50]);
    }

    /**
     * Iterate over every license matching the filters (follows cursors).
     * @param array<string,mixed> $filters
     * @return \Generator<int,array<string,mixed>>
     */
    public function iter(array $filters = []): \Generator
    {
        $cursor = null;
        do {
            $page = $this->list(['cursor' => $cursor] + $filters);
            foreach ($page as $item) {
                yield $item;
            }
            $cursor = $page->nextCursor;
        } while ($cursor);
    }

    /** PATCH fields: expires_at, max_machines, entitlements, metadata, note. @param array<string,mixed> $fields */
    public function update(string $id, array $fields): array
    {
        return (array) $this->a->request('PATCH', '/licenses/' . self::q($id), $fields);
    }

    public function suspend(string $id): array
    {
        return (array) $this->a->request('POST', '/licenses/' . self::q($id) . '/suspend', []);
    }

    public function reinstate(string $id): array
    {
        return (array) $this->a->request('POST', '/licenses/' . self::q($id) . '/reinstate', []);
    }

    public function revoke(string $id): array
    {
        return (array) $this->a->request('POST', '/licenses/' . self::q($id) . '/revoke', []);
    }

    public function renew(string $id, ?int $days = null): array
    {
        return (array) $this->a->request('POST', '/licenses/' . self::q($id) . '/renew', self::clean(['days' => $days]));
    }

    public function resetMachines(string $id): array
    {
        return (array) $this->a->request('POST', '/licenses/' . self::q($id) . '/reset-machines', []);
    }

    /**
     * Create an offline license file (the returned envelope is the file content).
     * @return mixed
     */
    public function offline(string $id, ?string $fingerprint = null, ?string $expiresAt = null)
    {
        return $this->a->request('POST', '/licenses/' . self::q($id) . '/offline', self::clean(['fingerprint' => $fingerprint, 'expires_at' => $expiresAt]));
    }

    /** Email the key to the license's customer. */
    public function send(string $id): array
    {
        return (array) $this->a->request('POST', '/licenses/' . self::q($id) . '/send', []);
    }

    public function machines(string $id): Page
    {
        return $this->a->requestList('/machines', ['license' => $id]);
    }
}

final class Products extends Resource
{
    /** @param array<string,mixed> $filters limit, cursor */
    public function list(array $filters = []): Page
    {
        return $this->a->requestList('/products', $filters);
    }

    /** Fields: name (required), platform ("desktop"|"web"|"roblox"|"mobile"|"other"), url. @param array<string,mixed> $fields */
    public function create(array $fields): array
    {
        return (array) $this->a->request('POST', '/products', self::clean($fields));
    }

    public function get(string $id): array
    {
        return (array) $this->a->request('GET', '/products/' . self::q($id));
    }

    /** @param array<string,mixed> $fields */
    public function update(string $id, array $fields): array
    {
        return (array) $this->a->request('PATCH', '/products/' . self::q($id), $fields);
    }

    /** @return mixed */
    public function delete(string $id)
    {
        return $this->a->request('DELETE', '/products/' . self::q($id));
    }
}

final class Policies extends Resource
{
    /** @param array<string,mixed> $filters product, limit, cursor */
    public function list(array $filters = []): Page
    {
        return $this->a->requestList('/policies', $filters);
    }

    /**
     * Fields: product, name (required); max_machines=1, require_fingerprint=true, duration_days=null,
     * trial=false, floating=false, offline_grace_hours=72, recheck_hours=6, entitlements=[],
     * min_version, max_version, move_cooldown_hours, key_format, key_prefix.
     * @param array<string,mixed> $fields
     */
    public function create(array $fields): array
    {
        $defaults = ['max_machines' => 1, 'require_fingerprint' => true, 'duration_days' => null, 'trial' => false,
            'floating' => false, 'offline_grace_hours' => 72, 'recheck_hours' => 6, 'entitlements' => []];
        return (array) $this->a->request('POST', '/policies', $fields + $defaults);
    }

    public function get(string $id): array
    {
        return (array) $this->a->request('GET', '/policies/' . self::q($id));
    }

    /** @param array<string,mixed> $fields */
    public function update(string $id, array $fields): array
    {
        return (array) $this->a->request('PATCH', '/policies/' . self::q($id), $fields);
    }

    /** @return mixed */
    public function delete(string $id)
    {
        return $this->a->request('DELETE', '/policies/' . self::q($id));
    }
}

final class Customers extends Resource
{
    /** @param array<string,mixed> $filters email, limit, cursor */
    public function list(array $filters = []): Page
    {
        return $this->a->requestList('/customers', $filters);
    }

    public function create(string $email, ?string $name = null): array
    {
        return (array) $this->a->request('POST', '/customers', self::clean(['email' => $email, 'name' => $name]));
    }
}

final class Machines extends Resource
{
    public function list(string $license): Page
    {
        return $this->a->requestList('/machines', ['license' => $license]);
    }

    /** Deactivate a machine from the server side. @return mixed */
    public function delete(string $id)
    {
        return $this->a->request('DELETE', '/machines/' . self::q($id));
    }
}

final class WebhookEndpoints extends Resource
{
    public function list(): Page
    {
        return $this->a->requestList('/webhook-endpoints', []);
    }

    /** Register an endpoint. The response contains `secret` exactly once. @param string[]|null $events */
    public function create(string $url, ?array $events = null): array
    {
        return (array) $this->a->request('POST', '/webhook-endpoints', ['url' => $url, 'events' => $events ?: ['*']]);
    }

    /** @return mixed */
    public function delete(string $id)
    {
        return $this->a->request('DELETE', '/webhook-endpoints/' . self::q($id));
    }
}

final class Events extends Resource
{
    public function list(?string $type = null, ?int $limit = null): Page
    {
        return $this->a->requestList('/events', ['type' => $type, 'limit' => $limit]);
    }
}
