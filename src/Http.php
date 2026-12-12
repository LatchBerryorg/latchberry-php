<?php

declare(strict_types=1);

namespace Latchberry;

/**
 * Minimal JSON HTTP transport: ext-curl when available, otherwise PHP streams.
 * A transport is any callable `fn(string $method, string $url, ?array $body, array $headers, float $timeout): array{0:int,1:string}`
 * that throws LatchberryException('NETWORK_ERROR') when the server cannot be reached
 * and returns HTTP error statuses instead of throwing.
 */
final class Http
{
    public const VERSION = '1.0.1';
    public const USER_AGENT = 'latchberry-php/1.0.1';

    /**
     * @param array<string,mixed>|null $body
     * @param array<string,string> $headers
     * @return array{0:int,1:string}
     */
    public static function request(string $method, string $url, ?array $body, array $headers, float $timeout): array
    {
        $hdrs = ['Accept' => 'application/json', 'User-Agent' => self::USER_AGENT] + $headers;
        $data = null;
        if ($body !== null) {
            $data = json_encode((object) $body, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
            $hdrs['Content-Type'] = 'application/json';
        }
        $lines = [];
        foreach ($hdrs as $k => $v) {
            $lines[] = "$k: $v";
        }
        if (function_exists('curl_init')) {
            $ch = curl_init($url);
            curl_setopt_array($ch, [
                CURLOPT_CUSTOMREQUEST => $method,
                CURLOPT_RETURNTRANSFER => true,
                CURLOPT_HTTPHEADER => $lines,
                CURLOPT_TIMEOUT_MS => (int) ($timeout * 1000),
                CURLOPT_CONNECTTIMEOUT_MS => (int) ($timeout * 1000),
                CURLOPT_FOLLOWLOCATION => false,
            ]);
            if ($data !== null) {
                curl_setopt($ch, CURLOPT_POSTFIELDS, $data);
            }
            $text = curl_exec($ch);
            if ($text === false) {
                $err = curl_error($ch);
                curl_close($ch);
                throw new LatchberryException('NETWORK_ERROR', 'Could not reach ' . strtok($url, '?') . ': ' . $err);
            }
            $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
            curl_close($ch);
            return [$status, (string) $text];
        }
        $ctx = stream_context_create(['http' => [
            'method' => $method,
            'header' => implode("\r\n", $lines),
            'content' => $data ?? '',
            'timeout' => $timeout,
            'ignore_errors' => true,
            'follow_location' => 0,
        ]]);
        $text = @file_get_contents($url, false, $ctx);
        $respHeaders = isset($http_response_header) ? $http_response_header : [];
        if ($text === false || !$respHeaders) {
            $e = error_get_last();
            throw new LatchberryException('NETWORK_ERROR', 'Could not reach ' . strtok($url, '?') . ': ' . ($e['message'] ?? 'unknown error'));
        }
        $status = 0;
        foreach ($respHeaders as $h) {
            if (preg_match('#^HTTP/\S+\s+(\d{3})#', $h, $m)) {
                $status = (int) $m[1];
            }
        }
        return [$status, (string) $text];
    }

    /**
     * Parse JSON; throw LatchberryException for non-2xx answers using the contract's
     * `{"error": {"code","message","field"}}` shape.
     * @return mixed
     */
    public static function raiseForStatus(int $status, string $text)
    {
        $parsed = $text !== '' ? json_decode($text, true) : null;
        if ($status >= 200 && $status < 300) {
            if ($parsed === null && $text !== '' && trim($text) !== 'null') {
                throw new LatchberryException('BAD_RESPONSE', 'The API returned non-JSON content.', $status);
            }
            return $parsed;
        }
        $err = is_array($parsed) && isset($parsed['error']) && is_array($parsed['error']) ? $parsed['error'] : null;
        if ($err !== null) {
            throw new LatchberryException((string) ($err['code'] ?? 'server_error'), (string) ($err['message'] ?? ''), $status,
                isset($err['field']) ? (string) $err['field'] : null, $parsed);
        }
        $defaults = [400 => 'invalid_request', 401 => 'unauthorized', 402 => 'plan_limit', 403 => 'forbidden',
            404 => 'not_found', 409 => 'conflict', 429 => 'rate_limited'];
        throw new LatchberryException($defaults[$status] ?? 'server_error', "HTTP $status", $status, null, $parsed ?? $text);
    }

    /** @param array<string,mixed>|null $query */
    public static function buildUrl(string $base, string $path, ?array $query = null): string
    {
        $url = rtrim($base, '/') . '/' . ltrim($path, '/');
        if ($query) {
            $q = [];
            foreach ($query as $k => $v) {
                if ($v === null) {
                    continue;
                }
                $q[$k] = $v === true ? 'true' : ($v === false ? 'false' : $v);
            }
            if ($q) {
                $url .= (strpos($url, '?') !== false ? '&' : '?') . http_build_query($q, '', '&', PHP_QUERY_RFC3986);
            }
        }
        return $url;
    }
}
