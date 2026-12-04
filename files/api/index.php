<?php
declare(strict_types=1);

/**
 * GateD whitelist API — ?action=list|add|remove — Bearer-key authenticated.
 *
 * Deliberately NOT part of the Access Portal document flow:
 *  - lives under its own docroot, aliased on the admin listener (:54321)
 *    in the container, or the gate's HTTPS vhost on bare-metal
 *  - refuses requests whose TCP peer is a CDN edge IP, so the public
 *    proxied portal path can never reach it — direct IP access only
 *  - requires TLS (the key must never cross the wire in cleartext)
 *
 * Failed auths share the portal's rate-limit policy: 3 free + 5/hour -> 429.
 */
require_once '/var/www/gated/portal-lib.php';

$RL_DIR    = '/dev/shm/gate-api-rl';
$RL_FREE   = 3;
$RL_HOURLY = 5;
$RL_WINDOW = 3600;

header('X-Robots-Tag: noindex, nofollow');
header('X-Content-Type-Options: nosniff');
header('Referrer-Policy: no-referrer');
header('Strict-Transport-Security: max-age=15552000');
header('Cache-Control: no-store');

function api_out(int $code, array $payload): void
{
    http_response_code($code);
    header('Content-Type: application/json; charset=utf-8');
    echo json_encode($payload) . "\n";
    exit;
}

// Dedicated API access log — surfaced in the admin Logs page. One line per
// request: ts | source ip | action | outcome.
function api_access_log(string $src, string $action, string $outcome): void
{
    $src     = str_replace(['|', "\r", "\n"], '-', $src ?: '-');
    $outcome = str_replace(["\r", "\n"], ' ', $outcome);
    @file_put_contents('/config/logs/api.log',
        date('c') . " | $src | $action | $outcome\n", FILE_APPEND | LOCK_EX);
}

// ---- reachability guards ----------------------------------------------------
// TLS only — a Bearer key over plain HTTP is a leaked key.
if (empty($_SERVER['HTTPS']) || $_SERVER['HTTPS'] === 'off') {
    api_access_log((string)($_SERVER['REMOTE_ADDR'] ?? '-'), 'deny', 'non-TLS request refused');
    api_out(403, ['ok' => false, 'error' => 'API requires HTTPS']);
}

// Never serve requests that arrived through the public CDN proxy — the API
// is for direct connections only (LAN, or a whitelisted WAN address).
$peer = (string)($_SERVER['REMOTE_ADDR'] ?? '');
if ($peer === '' || peer_is_cdn_edge($peer)) {
    api_access_log($peer, 'deny', 'CDN-edge peer refused');
    api_out(403, ['ok' => false, 'error' => 'API is not reachable via the CDN — connect directly']);
}

// ---- rate limit (same shape as the portal's failed-auth limiter) ------------
$rlIp   = get_client_ip() ?? $peer;
$file   = $RL_DIR . '/' . sha1($rlIp) . '.json';
$now    = time();
$fails  = is_readable($file)
    ? array_values(array_filter(
        (array)json_decode((string)file_get_contents($file), true),
        fn($t) => $now - (int)$t < $RL_WINDOW))
    : [];
if (count($fails) >= ($RL_FREE + $RL_HOURLY)) {
    gate_auth_log($rlIp, 'api-key', 'rate-limited');
    api_access_log($rlIp, 'auth', 'rate-limited');
    api_out(429, ['ok' => false, 'error' => 'too many failed attempts — try again later']);
}

// ---- auth -------------------------------------------------------------------
// The stored artifact is only the SHA-256 of the key (created once via the
// admin API page); the raw key is never on disk to compare against.
$kf   = '/config/state/api-key.sha256';
$hash = is_readable($kf) ? trim((string)file_get_contents($kf)) : '';
if ($hash === '') {
    api_access_log($rlIp, 'auth', 'no key configured');
    api_out(403, ['ok' => false, 'error' => 'no API key exists — generate one in the admin UI']);
}
// Bearer via HTTP_AUTHORIZATION (vhost SetEnvIf forwards it) or X-Api-Key;
// Basic-auth credentials also work since Apache already parses them —
// the key may ride as the password (`curl -u anything:KEY`) or the user.
$authed = false;
foreach ([
    preg_replace('/^Bearer\s+/i', '', (string)($_SERVER['HTTP_AUTHORIZATION'] ?? '')),
    (string)($_SERVER['HTTP_X_API_KEY'] ?? ''),
    (string)($_SERVER['PHP_AUTH_PW'] ?? ''),
    (string)($_SERVER['PHP_AUTH_USER'] ?? ''),
] as $tok) {
    $tok = trim($tok);
    if ($tok !== '' && hash_equals($hash, hash('sha256', $tok))) { $authed = true; break; }
}
if (!$authed) {
    $fails[] = $now;
    @mkdir($RL_DIR, 0700, true);
    @file_put_contents($file, json_encode($fails), LOCK_EX);
    gate_auth_log($rlIp, 'api-key', 'fail');
    api_access_log($rlIp, 'auth', 'bad key');
    api_out(401, ['ok' => false, 'error' => 'missing or invalid API key']);
}

// ---- actions ----------------------------------------------------------------
$ip     = trim((string)($_REQUEST['ip'] ?? ''));
$action = trim((string)($_REQUEST['action'] ?? ''));

switch ($action) {
    case 'list':
        exec('sudo /usr/local/sbin/gate-admin.sh wl-list 2>&1', $o, $rc);
        $entries = [];
        foreach ($o as $l) {
            if (preg_match('/-s (\S+)/', $l, $m)) {
                $e = ['source' => $m[1]];
                if (preg_match('/--comment (\S+)/', $l, $cm)) $e['comment'] = $cm[1];
                $entries[] = $e;
            }
        }
        api_access_log($rlIp, 'list', 'ok');
        api_out(200, ['ok' => true, 'entries' => $entries]);

    case 'add':
        $dur = trim((string)($_REQUEST['duration'] ?? ''));
        $map = ['1h'=>'1 hour','12h'=>'12 hours','24h'=>'24 hours',
                '2w'=>'2 weeks','1m'=>'1 month','6m'=>'6 months'];
        if ($ip === '') api_out(400, ['ok' => false, 'error' => 'ip required']);
        if ($dur !== 'permanent' && !isset($map[$dur])) {
            api_out(400, ['ok' => false, 'error' => 'duration must be one of: ' . implode(', ', array_keys($map)) . ', permanent']);
        }
        // add shares the portal's dedupe semantics: a timed duplicate is
        // replaced by the latest request, a non-timed one is a no-op.
        $cmd = $dur === 'permanent'
            ? sprintf('sudo /usr/local/sbin/ip-whitelist.sh permanent %s', escapeshellarg($ip))
            : sprintf('sudo /usr/local/sbin/ip-whitelist.sh add %s %s', escapeshellarg($ip), escapeshellarg($map[$dur]));
        exec($cmd . ' 2>&1', $o, $rc);
        $joined = implode(' ', $o);
        gate_auth_log($rlIp, 'api-key', "api add $ip $dur rc=$rc");
        api_access_log($rlIp, 'add', "$ip $dur rc=$rc");
        $status = $rc !== 0 ? 'failed: general'
                : (str_contains($joined, 'Already whitelisted') ? 'failed: duplicate'
                : (str_contains($joined, 'Replacing existing timed entry') ? 'success: replaced previous' : 'success'));
        whitelist_audit_log('api-key', $dur === 'permanent' ? 'add-permanent' : 'add-timed',
            $ip, $rlIp, $status, $dur === 'permanent' ? 'no expiry' : ($map[$dur] ?? $dur));
        api_out($rc === 0 ? 200 : 500, ['ok' => $rc === 0, 'output' => $joined]);

    case 'remove':
        if ($ip === '') api_out(400, ['ok' => false, 'error' => 'ip required']);
        exec(sprintf('sudo /usr/local/sbin/ip-whitelist.sh remove %s', escapeshellarg($ip)) . ' 2>&1', $o, $rc);
        $joined = implode(' ', $o);
        gate_auth_log($rlIp, 'api-key', "api remove $ip rc=$rc");
        api_access_log($rlIp, 'remove', "$ip rc=$rc");
        whitelist_audit_log('api-key', 'remove', $ip, $rlIp,
            str_contains($joined, 'No rules found') ? 'failed: not found' : 'success', '');
        api_out($rc === 0 ? 200 : 500, ['ok' => $rc === 0, 'output' => implode("\n", $o)]);

    default:
        api_out(404, ['ok' => false, 'error' => "unknown api action: $action"]);
}
