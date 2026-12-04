<?php
declare(strict_types=1);

/**
 * Shared helpers for the Access Portal (index.php) and the standalone API
 * endpoint (api/). Both need the same real-IP resolution, CDN-edge peer
 * detection, conf reader and auth log — kept here so they can't drift.
 */

// Login event log — one line per outcome, shared with the admin UI logger.
function gate_auth_log(string $ip, ?string $user, string $result): void
{
    $ip   = str_replace(['|', "\r", "\n"], '-', $ip);
    $user = str_replace(['|', "\r", "\n"], '-', $user ?: '-');
    @file_put_contents('/config/logs/auth.log',
        date('c') . " | portal | $ip | $user | $result\n",
        FILE_APPEND | LOCK_EX);
}

// Strip a trailing :port (or [v6]:port) from a host:port token.
function strip_host_port(string $v): string
{
    if (str_starts_with($v, '[')) {
        $end = strpos($v, ']');
        return $end !== false ? substr($v, 1, $end - 1) : $v;
    }
    return preg_replace('/:\d+$/', '', $v);
}

// Is the TCP peer a known CDN edge address? Decides both whether the
// provider's real-IP header is trustworthy AND whether the request arrived
// through the public CDN path (the API refuses those).
function peer_is_cdn_edge(string $peer): bool
{
    foreach (@file('/config/cdn-ranges.txt', FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: [] as $cidr) {
        if ($cidr !== '' && ip_in_cidr($peer, trim($cidr))) return true;
    }
    return false;
}

function get_client_ip(): ?string
{
    $peer = (string)($_SERVER['REMOTE_ADDR'] ?? '');

    if ($peer !== '' && peer_is_cdn_edge($peer)) {
        $prov = gate_config('CDN_PROVIDER') ?: 'cloudflare';
        $hdr = match ($prov) {
            'cloudfront' => $_SERVER['HTTP_CLOUDFRONT_VIEWER_ADDRESS'] ?? '',
            'gcore'      => $_SERVER['HTTP_X_REAL_IP'] ?? '',
            default      => $_SERVER['HTTP_CF_CONNECTING_IP'] ?? '',
        };
        $ip = filter_var(strip_host_port(trim($hdr)), FILTER_VALIDATE_IP);
        if ($ip !== false) {
            return $ip;
        }
    }

    // Direct traffic (LAN ranges, whitelisted visitors): the peer IS the
    // client. No client-supplied header may override this.
    return filter_var($peer, FILTER_VALIDATE_IP) ?: null;
}

// Read one KEY="value" pair out of /etc/gated.conf.
function gate_config(string $key): ?string
{
    static $conf = null;
    if ($conf === null) {
        $conf = [];
        $path = '/etc/gated.conf';
        if (is_readable($path)) {
            foreach (file($path, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) as $line) {
                if (preg_match('/^\s*([A-Z0-9_]+)\s*=\s*"?([^"#]*)"?/', $line, $m)) {
                    $conf[$m[1]] = $m[2];
                }
            }
        }
    }
    return $conf[$key] ?? null;
}

// One line per whitelist change — shared with the admin UI's audit_log().
// Format: ts | actor | action | ip | from | status | detail — "from" is the
// actor's source address (API caller's peer, portal visitor, admin's IP);
// status is success | success: replaced previous | failed: duplicate | failed: not found | failed: general.
function whitelist_audit_log(string $actor, string $action, string $ip,
                             string $from, string $status, string $detail): void
{
    $actor  = str_replace(['|', "\r", "\n"], '-', $actor);
    $from   = str_replace(['|', "\r", "\n"], '-', $from ?: '-');
    $detail = str_replace(["\r", "\n"], ' ', $detail);
    // Always log CIDR form so the column reads consistently (1.1.1.1 -> /32).
    if ($ip !== '' && !str_contains($ip, '/')) {
        $ip .= str_contains($ip, ':') ? '/128' : '/32';
    }
    @file_put_contents('/config/logs/whitelist-audit.log',
        date('c') . " | $actor | $action | $ip | $from | $status | $detail\n",
        FILE_APPEND | LOCK_EX);
}

// Is $ip inside $cidr? Bare addresses are treated as /32 or /128.
function ip_in_cidr(string $ip, string $cidr): bool
{
    if (!str_contains($cidr, '/')) {
        $cidr .= str_contains($ip, ':') ? '/128' : '/32';
    }
    [$subnet, $bits] = explode('/', $cidr);
    if (!ctype_digit($bits)) return false;
    $ipBin  = @inet_pton($ip);
    $subBin = @inet_pton($subnet);
    if (!$ipBin || !$subBin || strlen($ipBin) !== strlen($subBin)) return false;
    $bytes = intdiv((int)$bits, 8);
    $rem   = (int)$bits % 8;
    if ($bytes > 0 && substr($ipBin, 0, $bytes) !== substr($subBin, 0, $bytes)) return false;
    if ($rem > 0) {
        $mask = 0xFF << (8 - $rem) & 0xFF;
        if ((ord($ipBin[$bytes]) & $mask) !== (ord($subBin[$bytes]) & $mask)) return false;
    }
    return true;
}
