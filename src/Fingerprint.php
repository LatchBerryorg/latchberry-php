<?php

declare(strict_types=1);

namespace Latchberry;

/**
 * Stable, privacy-preserving machine fingerprints:
 * `sha256_hex(product_id . ":" . strtolower(machine_id))`.
 * Same formula and sources as every other Latchberry SDK, so apps on one machine agree.
 *
 * Sources: Windows MachineGuid (HKLM\SOFTWARE\Microsoft\Cryptography), macOS
 * IOPlatformUUID (ioreg), Linux /etc/machine-id or /var/lib/dbus/machine-id
 * (/etc/hostid on BSD); fallback hostname + "|" + first MAC address.
 */
final class Fingerprint
{
    /** @var string|null */
    private static $cached = null;

    public static function machineId(): string
    {
        if (self::$cached !== null) {
            return self::$cached;
        }
        $value = null;
        if (PHP_OS_FAMILY === 'Windows') {
            $value = self::windows();
        } elseif (PHP_OS_FAMILY === 'Darwin') {
            $value = self::macos();
        } else {
            foreach (['/etc/machine-id', '/var/lib/dbus/machine-id', '/etc/hostid'] as $path) {
                if (@is_readable($path)) {
                    $v = trim((string) @file_get_contents($path));
                    if ($v !== '') {
                        $value = $v;
                        break;
                    }
                }
            }
        }
        if ($value === null || $value === '') {
            $value = gethostname() . '|' . self::mac();
        }
        return self::$cached = strtolower(trim($value));
    }

    public static function fingerprint(string $product): string
    {
        return hash('sha256', $product . ':' . self::machineId());
    }

    private static function windows(): ?string
    {
        if (!function_exists('shell_exec')) {
            return null;
        }
        $out = (string) @shell_exec('reg query "HKLM\SOFTWARE\Microsoft\Cryptography" /v MachineGuid /reg:64 2>NUL');
        if (preg_match('/MachineGuid\s+REG_SZ\s+(\S+)/i', $out, $m)) {
            return $m[1];
        }
        return null;
    }

    private static function macos(): ?string
    {
        if (!function_exists('shell_exec')) {
            return null;
        }
        $out = (string) @shell_exec('ioreg -rd1 -c IOPlatformExpertDevice 2>/dev/null');
        if (preg_match('/"IOPlatformUUID"\s*=\s*"([^"]+)"/', $out, $m)) {
            return $m[1];
        }
        return null;
    }

    private static function mac(): string
    {
        foreach ((array) @glob('/sys/class/net/*/address') as $f) {
            if (strpos((string) $f, '/lo/') !== false) {
                continue;
            }
            $a = trim((string) @file_get_contents((string) $f));
            if ($a !== '' && $a !== '00:00:00:00:00:00') {
                return str_replace(':', '', $a);
            }
        }
        return '000000000000';
    }
}
