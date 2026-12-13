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
    $ip     = str_replace(['|', "\r", "\n"], '-', $ip);
    $user   = str_replace(['|', "\r", "\n"], '-', $user ?: '-');
    $result = str_replace(["\r", "\n"], ' ', $result);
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
    is_dir('/config/logs/audit') || @mkdir('/config/logs/audit', 0770, true);
    @file_put_contents('/config/logs/audit/whitelist-audit.log',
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

// ---- sliding-window failed-auth limiter -------------------------------------
// gate_rl_check: true once $key has >= $max fails inside $window seconds.
// gate_rl_record: append a failure timestamp. Both are flock-serialized —
// the previous LOCK_EX write alone didn't serialize the read half of the
// read-modify-write, letting concurrent bursts under-count past the cap.
function gate_rl_check(string $dir, string $key, int $max, int $window): bool
{
    $fails = gate_rl_read($dir, $key, $window);
    return count($fails) >= $max;
}

function gate_rl_record(string $dir, string $key, int $window): void
{
    @mkdir($dir, 0700, true);
    $fp = @fopen($dir . '/' . sha1($key) . '.json', 'c+');
    if (!$fp) return;                     // store broken: fail open
    flock($fp, LOCK_EX);
    $fails   = gate_rl_read_fp($fp, $window);
    $fails[] = time();
    ftruncate($fp, 0);
    rewind($fp);
    fwrite($fp, json_encode($fails));
    flock($fp, LOCK_UN);
    fclose($fp);
}

function gate_rl_read(string $dir, string $key, int $window): array
{
    $fp = @fopen($dir . '/' . sha1($key) . '.json', 'r');
    if (!$fp) return [];
    flock($fp, LOCK_SH);
    $fails = gate_rl_read_fp($fp, $window);
    flock($fp, LOCK_UN);
    fclose($fp);
    return $fails;
}

function gate_rl_read_fp($fp, int $window): array
{
    $now = time();
    return array_values(array_filter(
        (array)json_decode((string)stream_get_contents($fp), true),
        fn($t) => $now - (int)$t < $window));
}

// ---- basic-auth check shared by index.php and mfa.php ------------------------
// Verifies PHP_AUTH_* against the gate htpasswd file, rate-limits failures
// per real client IP (3 free + 5/hour -> 429), starts the session, logs the
// first success per session, and returns the authenticated username.
// On failure this exits with a 401 challenge (or 429) — callers get a string.
function gate_portal_require_auth(): string
{
    $HTPASSWD  = '/etc/apache2/.htpasswd-gate';
    $RL_DIR    = '/dev/shm/gate-portal-rl';
    $RL_FREE   = 3;
    $RL_HOURLY = 5;
    $RL_WINDOW = 3600;

    // Session starts only once credentials are actually presented: a
    // bare probe gets a generic 401 — no Set-Cookie, no session headers,
    // and no session file churned per unauthenticated hit. The cookie
    // name still must differ from the admin's (cookies ignore :port),
    // and the session has to exist before the credential check so a
    // just-rotated password can be recognised (pw_prev grace below).
    // usernames are canonical lowercase (set at creation) — normalise the
    // browser's input so "Alice@x.com" and "alice@x.com" are the same user
    $gateUser = isset($_SERVER['PHP_AUTH_USER'])
        ? strtolower($_SERVER['PHP_AUTH_USER']) : null;
    $gatePass = $_SERVER['PHP_AUTH_PW']   ?? null;
    if ($gateUser !== null) {
        ini_set('session.use_strict_mode', '1');   // refuse client-chosen ids
        session_name('GATESESSID');
        // Persist under /config like the admin UI so sessions survive a
        // container recreate — shared dir is fine with distinct names.
        // Bare-metal /config is root-owned — only point the save path
        // there when the dir actually exists (install.sh/entrypoint).
        if (is_dir('/config/sessions') || @mkdir('/config/sessions', 0700, true)) {
            session_save_path('/config/sessions');
        }
        session_set_cookie_params([
            'lifetime' => 0,
            'path'     => '/',
            'secure'   => true,
            'httponly' => true,
            'samesite' => 'Lax',
        ]);
        session_start();
    }
    $found    = null;
    if ($gateUser !== null && is_readable($HTPASSWD)) {
        foreach (file($HTPASSWD, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) as $cred) {
            [$u, $h] = explode(':', $cred, 2) + [null, null];
            if ($u === $gateUser && $h) { $found = $h; break; }
        }
    }
    // Always run bcrypt — skipping verify for an unknown user lets an
    // online brute-forcer enumerate valid usernames by response time.
    // (dummy hash is a valid bcrypt of a non-secret at the same cost.)
    $authed = $gateUser !== null && $gatePass !== null
        && password_verify($gatePass,
            $found ?: '$2y$05$A19KlbZIZykqyNgNhmBituGH97Px5aNSOIbQGkfAxRzyltyf7pmqK');
    $viaGrace = false;
    if (!$authed && $gateUser !== null) {
        // Grace window: a self-service password change invalidated the
        // credentials the browser keeps re-sending — without this, every
        // post-change request 401s (and burns the rate limiter) before the
        // browser reprompts. The session cookie is the continuity proof:
        // the OLD password is accepted only alongside this session.
        $g = $_SESSION['pw_prev'] ?? null;
        if (is_array($g) && ($g['user'] ?? '') === $gateUser
            && (int)($g['until'] ?? 0) >= time()
            && password_verify((string)$gatePass, (string)($g['hash'] ?? 'x'))) {
            $authed = $viaGrace = true;
        }
    }
    if (!$authed) {
        $rlIp = get_client_ip();
        $deny = $rlIp !== null
            && gate_rl_check($RL_DIR, $rlIp, $RL_FREE + $RL_HOURLY, $RL_WINDOW);
        if ($deny) {
            gate_auth_log($rlIp ?? '-', $gateUser, 'rate-limited');
            header('HTTP/1.1 429 Too Many Requests');
            header('Content-Type: text/plain; charset=utf-8');
            exit("Too many failed attempts — try again later.\n");
        }
        if ($rlIp !== null) gate_rl_record($RL_DIR, $rlIp, $RL_WINDOW);
        gate_auth_log($rlIp ?? '-', $gateUser, 'fail');
        header('WWW-Authenticate: Basic realm="Restricted Area"');
        header('HTTP/1.1 401 Unauthorized');
        header('Content-Type: text/plain; charset=utf-8');
        exit("Authentication required.\n");
    }
    // Downstream code (incl. the audit log) keys on REMOTE_USER — populate it
    // as Apache would have.
    $_SERVER['REMOTE_USER'] = $gateUser;
    if (!$viaGrace) unset($_SESSION['pw_prev']);   // live creds supersede the grace

    // Rotate the session id on the anonymous -> authenticated transition:
    // strict_mode only refuses ids the server never minted, so a real
    // (planted) pre-auth id would otherwise survive the privilege change.
    if (empty($_SESSION['auth_rotated'])) {
        session_regenerate_id(true);
        $_SESSION['auth_rotated'] = true;
    }

    // Basic auth re-sends credentials on every request — log the login once per
    // session, not per page load.
    if (empty($_SESSION['auth_logged'])) {
        $_SESSION['auth_logged'] = true;
        gate_auth_log(get_client_ip() ?? '-', $gateUser, 'ok');
    }
    return $gateUser;
}

// ---- Access Portal user attributes -------------------------------------------
// Sidecar to .htpasswd-gate keyed by username: { mfa, secret, must_reset,
// last_totp }. Lives beside the htpasswd file in /config/auth (www-data-
// writable on both docker and bare-metal installs). Passwords are NEVER
// stored here — only flags and the TOTP seed.
function gate_attrs(): array
{
    $j = @json_decode((string)@file_get_contents('/config/auth/portal-attrs.json'), true);
    return is_array($j) ? $j : [];
}
function gate_attrs_save(array $a): void
{
    @mkdir('/config/auth', 0750, true);
    file_put_contents('/config/auth/portal-attrs.json.tmp',
        json_encode($a, JSON_PRETTY_PRINT) . "\n", LOCK_EX);
    @chmod('/config/auth/portal-attrs.json.tmp', 0640);
    @rename('/config/auth/portal-attrs.json.tmp', '/config/auth/portal-attrs.json');
}
// Read-modify-write under an flock — concurrent writers (portal + admin UI)
// otherwise lose each other's attribute updates.
function gate_attrs_update(callable $fn): void
{
    $lock = @fopen('/config/auth/portal-attrs.lock', 'c');
    if ($lock) flock($lock, LOCK_EX);
    $a = gate_attrs();
    $fn($a);
    gate_attrs_save($a);
    if ($lock) { flock($lock, LOCK_UN); fclose($lock); }
}

// Access Portal user lifecycle log — one line per event:
// ts | actor | actor ip | subject user | event. Never logs passwords or codes.
function portal_user_log(string $actor, string $ip, string $user, string $event): void
{
    $actor = str_replace(['|', "\r", "\n"], '-', $actor ?: '-');
    $ip    = str_replace(['|', "\r", "\n"], '-', $ip ?: '-');
    $user  = str_replace(['|', "\r", "\n"], '-', $user ?: '-');
    $event = str_replace(["\r", "\n"], ' ', $event);
    @file_put_contents('/config/logs/portal-users.log',
        date('c') . " | $actor | $ip | $user | $event\n", FILE_APPEND | LOCK_EX);
}

// ---- TOTP (RFC 6238) ----------------------------------------------------------
function b32enc(string $bin): string
{
    $map  = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    $bits = '';
    foreach (str_split($bin) as $ch) $bits .= str_pad(decbin(ord($ch)), 8, '0', STR_PAD_LEFT);
    $out = '';
    for ($i = 0; $i < strlen($bits); $i += 5) {
        $out .= $map[bindec(str_pad(substr($bits, $i, 5), 5, '0'))];
    }
    return $out;
}
function b32dec(string $s): ?string
{
    $s    = strtoupper(preg_replace('/[^A-Za-z2-7]/', '', $s));
    $map  = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    $bits = '';
    foreach (str_split($s) as $c) {
        $v = strpos($map, $c);
        if ($v === false) return null;
        $bits .= str_pad(decbin($v), 5, '0', STR_PAD_LEFT);
    }
    $out = '';
    for ($i = 0; $i + 8 <= strlen($bits); $i += 8) {
        $out .= chr(bindec(substr($bits, $i, 8)));
    }
    return $out;
}
function gate_totp_new_secret(): string
{
    return b32enc(random_bytes(20));   // 160-bit seed — the standard size
}
function totp_at(string $secretB32, int $counter): string
{
    $key  = b32dec($secretB32) ?? '';
    $hash = hash_hmac('sha1', pack('N*', 0, $counter), $key, true);
    $off  = ord($hash[19]) & 0x0F;
    $code = ((ord($hash[$off]) & 0x7F) << 24 | (ord($hash[$off + 1]) & 0xFF) << 16
           | (ord($hash[$off + 2]) & 0xFF) << 8 | (ord($hash[$off + 3]) & 0xFF)) % 1000000;
    return str_pad((string)$code, 6, '0', STR_PAD_LEFT);
}
// Verify a 6-digit code against the current and adjacent 30s steps, refusing
// replays of any counter already accepted ($after = last accepted counter).
// Returns the matched counter for the caller to persist, or null.
function totp_match(string $secretB32, string $code, int $after = -1): ?int
{
    if (!preg_match('/^\d{6}$/', $code)) return null;
    $now = intdiv(time(), 30);
    for ($d = -1; $d <= 1; $d++) {
        $c = $now + $d;
        if ($c > $after && hash_equals(totp_at($secretB32, $c), $code)) return $c;
    }
    return null;
}
// otpauth:// URI for authenticator apps — issuer/name carries GateD + the
// gate FQDN, the account label carries the username (emails work as
// usernames, so the email ends up in the app listing).
function gate_otpauth_uri(string $user, string $secret): string
{
    $host   = gate_config('GATE_HOSTNAME');
    $issuer = 'GateD' . ($host !== '' ? ': ' . $host : '');
    return 'otpauth://totp/' . rawurlencode($issuer . ':' . $user)
         . '?secret=' . $secret . '&issuer=' . rawurlencode($issuer);
}
