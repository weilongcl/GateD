<?php
// Shared helpers for GateD admin UI. All privileged work goes through
// sudo gate-admin.sh — www-data never writes conf/vhosts/crontab directly.

const CONFIG_DIR = '/config';
const CONF       = '/etc/gated.conf';
const ADMIN_AUTH = '/config/auth/admin.passwd';
const GATE_AUTH  = '/config/auth/.htpasswd-gate';
const GATE_META  = '/config/auth/gate-users.comments';
// Per-user portal attributes (mfa/secret/must_reset) + TOTP + the
// portal-users log are shared with the Access Portal — same container
// filesystem, single implementation, no drift. Function-only file.
require_once '/var/www/gated/portal-lib.php';
const JOBS_DIR   = '/config/jobs';
const STAGE_DIR  = '/config/stage';
const VHOSTS_DIR = '/config/vhosts';
const LOGS_DIR   = '/config/logs';
const GATE_ADMIN = '/usr/local/sbin/gate-admin.sh';

// Persist sessions under /config so recreates don't log everyone out.
if (is_dir('/config')) {
    @mkdir('/config/sessions', 0700, true);
    session_save_path('/config/sessions');
}
ini_set('session.use_strict_mode', '1');   // refuse client-chosen ids
// Distinct cookie name — cookies ignore :port, so sharing PHPSESSID with
// the Access Portal on the same host would stomp sessions both ways.
session_name('GATEADMINSESSID');
session_set_cookie_params([
    'lifetime' => 0,
    'path'     => '/',
    'secure'   => true,
    'httponly' => true,
    'samesite' => 'Lax',
]);
session_start();

// Response hardening — every admin page (and the JSON/download endpoints)
// gets the same baseline: no framing, no sniffing, no caching of
// authenticated content, TLS-only, never indexed.
header('X-Frame-Options: DENY');
header('X-Content-Type-Options: nosniff');
header('Referrer-Policy: no-referrer');
header('Strict-Transport-Security: max-age=15552000');
header('X-Robots-Tag: noindex, nofollow');
header('Cache-Control: no-store');
header("Content-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-inline'; "
     . "style-src 'self' 'unsafe-inline'; "
     . "font-src 'self'; img-src 'self' data:; "
     . "connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'");

function esc(string $s): string { return htmlspecialchars($s, ENT_QUOTES, 'UTF-8'); }

function csrf_token(): string {
    if (empty($_SESSION['csrf'])) $_SESSION['csrf'] = bin2hex(random_bytes(32));
    return $_SESSION['csrf'];
}
function csrf_check(): void {
    $ok = isset($_POST['csrf'], $_SESSION['csrf'])
        && hash_equals($_SESSION['csrf'], $_POST['csrf']);
    if (!$ok) { http_response_code(403); exit('CSRF check failed'); }
}
function csrf_field(): string {
    return '<input type="hidden" name="csrf" value="' . esc(csrf_token()) . '">';
}

function admin_exists(): bool { return file_exists(ADMIN_AUTH); }

// ---- admin MFA (TOTP) ------------------------------------------------------
// One admin user, one secret — /config/auth/admin.totp as JSON
// {secret, last_totp}. null/absent = MFA off. TOTP helpers come from
// portal-lib.php (required above).
function admin_mfa(): ?array {
    $j = @json_decode((string)@file_get_contents(CONFIG_DIR . '/auth/admin.totp'), true);
    return (is_array($j) && ($j['secret'] ?? '') !== '') ? $j : null;
}
function admin_mfa_save(?array $m): void {
    $f = CONFIG_DIR . '/auth/admin.totp';
    if ($m === null) { @unlink($f); return; }
    file_put_contents($f . '.tmp', json_encode($m) . "\n", LOCK_EX);
    @chmod($f . '.tmp', 0640);
    rename($f . '.tmp', $f);
}
// otpauth:// URI — issuer/name carries GateD Admin + the gate FQDN.
function admin_otpauth_uri(string $user, string $secret): string {
    $host   = strtolower(trim(conf_get('GATE_HOSTNAME')));
    $issuer = 'GateD Admin' . ($host !== '' ? ': ' . $host : '');
    return 'otpauth://totp/' . rawurlencode($issuer . ':' . $user)
         . '?secret=' . $secret . '&issuer=' . rawurlencode($issuer);
}

function logged_in(): bool { return !empty($_SESSION['admin']); }

function require_login(): void {
    if (!admin_exists()) { header('Location: login.php?setup=1'); exit; }
    if (!logged_in())    { header('Location: login.php'); exit; }
}

// Run gate-admin.sh with argv-array semantics. Returns [exit_code, output].
function admin_run(array $args): array {
    $cmd = 'sudo -n ' . escapeshellarg(GATE_ADMIN);
    foreach ($args as $a) $cmd .= ' ' . escapeshellarg((string)$a);
    $cmd .= ' 2>&1';
    exec($cmd, $out, $rc);
    return [$rc, implode("\n", $out)];
}

// Launch a job in the background; returns the job id.
function job_start(string $type, array $args): string {
    $id = 'j' . bin2hex(random_bytes(8));
    file_put_contents(JOBS_DIR . "/$id.req",  $type . "\n");
    file_put_contents(JOBS_DIR . "/$id.args", implode("\n", $args) . "\n");
    file_put_contents(JOBS_DIR . "/$id.log",  "");
    file_put_contents(JOBS_DIR . "/$id.status", "queued\n");
    exec('sudo -n ' . escapeshellarg(GATE_ADMIN) . ' job-run '
        . escapeshellarg($id) . ' >/dev/null 2>&1 &');
    return $id;
}
// Job ids are request input (certbot.php?job=…) — without the charset pin a
// "../" value would let the log read reach any *.log on the filesystem.
function job_id_valid(string $id): bool {
    return (bool)preg_match('/^j[0-9a-f]{16}$/', $id);
}
function job_status(string $id): string {
    if (!job_id_valid($id)) return 'unknown';
    $f = JOBS_DIR . "/$id.status";
    return file_exists($f) ? trim(file_get_contents($f)) : 'unknown';
}
function job_log(string $id): string {
    if (!job_id_valid($id)) return '';
    $f = JOBS_DIR . "/$id.log";
    return file_exists($f) ? file_get_contents($f) : '';
}

// ---- conf parsing (KEY="value" lines) --------------------------------------
function conf_all(): array {
    $out = [];
    if (!is_readable(CONF)) return $out;
    foreach (file(CONF) as $line) {
        if (preg_match('/^([A-Z0-9_]+)="(.*)"\s*$/', trim($line), $m)) {
            $out[$m[1]] = stripcslashes($m[2]);
        }
    }
    return $out;
}
function conf_get(string $key, string $default = '', bool $fresh = false): string {
    static $conf = null;
    if ($fresh || $conf === null) $conf = conf_all();
    return $conf[$key] ?? $default;
}

// Drop the per-request conf cache after a successful conf-set so the page
// re-renders with the values just saved instead of looking reverted.
function conf_flush(): void {
    conf_get('', '', true);
}

// Reconcile the managed crontab with the Access Portal exposure setting:
// the CDN edge-refresh line is commented out (with a marker explaining why)
// while the portal is not exposed to the internet, and restored when it is.
// Adds the line when absent so the toggle always has something to act on.
function portal_wan_cron_sync(string $crontab, bool $exposed): string {
    $match  = 'update-cdn-whitelist.sh';
    $marker = '# [portal-wan:off — Access Portal not exposed to the internet] ';
    $found  = false;
    $lines  = [];
    foreach (explode("\n", $crontab) as $l) {
        if (trim($l) === '') continue;
        if (str_contains($l, $match)) {
            $found = true;
            $body  = preg_replace('/^\s*#\s*(\[[^\]]*\]\s*)?/', '', $l);
            $l     = $exposed ? $body : $marker . $body;
        }
        $lines[] = $l;
    }
    if (!$found) {
        $line    = '15 5 * * 0 /usr/local/sbin/' . $match;
        $lines[] = $exposed ? $line : $marker . $line;
    }
    return implode("\n", $lines) . "\n";
}

// Same mechanism as the CDN refresh line: the DDNS scheduled check is
// commented out of the managed crontab (with a marker saying why) while
// DDNS_ENABLED is off — an hourly no-op spawns nothing. Manual Run-now
// still works: gate-admin ddns-run bypasses the master switch.
function ddns_cron_sync(string $crontab, bool $enabled): string {
    $match  = 'ddns-update.sh';
    $marker = '# [ddns:off — DDNS not enabled] ';
    $found  = false;
    $lines  = [];
    foreach (explode("\n", $crontab) as $l) {
        if (trim($l) === '') continue;
        if (str_contains($l, $match)) {
            $found = true;
            $body  = preg_replace('/^\s*#\s*(\[[^\]]*\]\s*)?/', '', $l);
            $l     = $enabled ? $body : $marker . $body;
        }
        $lines[] = $l;
    }
    if (!$found) {
        $line    = '7 * * * * /usr/local/sbin/' . $match;
        $lines[] = $enabled ? $line : $marker . $line;
    }
    return implode("\n", $lines) . "\n";
}

// The downloadable API spec (api.php?spec=1) — kept in code so it always
// matches what the portal actually implements.
function gate_api_spec(): array {
    return [
        'name'     => 'GateD whitelist API',
        'version'  => 2,
        'base_url' => 'https://<host-or-LAN-IP>:54321/api/',
        'auth'     => [
            'type'   => 'bearer',
            'header' => 'Authorization: Bearer <api-key>',
            'alt'    => 'X-Api-Key: <api-key>, or HTTP basic auth with the key as user or password',
        ],
        'endpoints' => [
            [
                'method' => 'GET or POST', 'path' => '/api/?action=list',
                'description' => 'List current WHITELIST entries (source + comment).',
                'params' => [],
            ],
            [
                'method' => 'GET or POST', 'path' => '/api/?action=add',
                'description' => 'Whitelist an address for a duration (or permanently).',
                'params' => [
                    'ip'       => 'IPv4/IPv6 address or CIDR — required',
                    'duration' => '1h | 12h | 24h | 2w | 1m | 6m | permanent — required',
                ],
            ],
            [
                'method' => 'GET or POST', 'path' => '/api/?action=remove',
                'description' => 'Remove whitelist entries for an address.',
                'params' => ['ip' => 'IPv4/IPv6 address or CIDR — required'],
            ],
        ],
        'dedupe'    => 'Exact-match only: adding an IP that already holds a timed entry replaces it (latest wins); if the existing entry is not timed, the request is a successful no-op.',
        'responses' => 'JSON — { "ok": bool, "entries": [...], "output": "...", "error": "..." }',
        'notes'     => [
            'Exactly one API key exists at a time — delete before generating a new one.',
            'The key is shown once at creation and stored server-side only as a SHA-256 hash.',
            'The API is local-only by design: it is served on the admin listener (:54321) rather than the portal, HTTPS is required, and requests whose TCP peer is a CDN edge IP are refused — it cannot be reached through the public Access Portal path.',
            'Failed auths are rate-limited per source IP (3 free + 5/hour) and recorded in the auth log.',
        ],
    ];
}

// ---- FORWARD_MAP parsing ----------------------------------------------------
// entry -> [listen, target, target_port, proto]; accepts "ip:port" and
// "listen:ip:port" triples, each optionally suffixed /tcp|udp|both.
function map_entry(string $e): ?array {
    $proto = 'tcp';
    if (str_contains($e, '/')) {
        [$e, $proto] = explode('/', $e, 2);
        if (!in_array($proto, ['tcp', 'udp', 'both'], true)) return null;
    }
    if (preg_match('/^(\d+):(.+):(\d+)$/', $e, $m)) return [$m[1], $m[2], $m[3], $proto];
    if (preg_match('/^(.+):(\d+)$/', $e, $m))       return [$m[2], $m[1], $m[2], $proto];
    return null;
}
// FORWARD_NAMES holds "listen/proto=Display Name" pairs parallel to
// FORWARD_MAP — display-only metadata the firewall/deploy pages use to
// label which router rule belongs to which service.
function forward_names(): array {
    $out = [];
    foreach (array_filter(explode(',', conf_get('FORWARD_NAMES'))) as $p) {
        $eq = strpos($p, '=');
        if ($eq !== false) $out[substr($p, 0, $eq)] = substr($p, $eq + 1);
    }
    return $out;
}
function forward_names_str(array $names): string {
    $kv = [];
    foreach ($names as $k => $v) $kv[] = "$k=$v";
    return implode(',', $kv);
}
// Prune name pairs to entries that exist in the given map — drops orphans
// left by removals or raw-map edits.
function forward_names_prune(array $names, array $map): array {
    $live = [];
    foreach ($map as $f) $live["{$f['listen']}/{$f['proto']}"] = true;
    return array_intersect_key($names, $live);
}
function forward_map(): array {
    $raw = conf_get('FORWARD_MAP');
    $names = forward_names();
    $out = [];
    foreach (array_filter(explode(',', $raw)) as $e) {
        $p = map_entry(trim($e));
        if ($p) $out[] = ['listen' => $p[0], 'target' => $p[1], 'port' => $p[2],
                          'proto' => $p[3], 'raw' => trim($e),
                          'name' => $names["$p[0]/$p[3]"] ?? null];
    }
    return $out;
}
// A listen port is claimed per transport protocol; "both" occupies tcp+udp,
// so it collides with anything on the same port while tcp and udp entries
// may coexist. Returns the conflicting map entry or null.
function forward_conflict(array $map, string $listen, string $proto): ?array {
    foreach ($map as $f) {
        if ($f['listen'] !== $listen) continue;
        if ($f['proto'] === 'both' || $proto === 'both' || $f['proto'] === $proto)
            return $f;
    }
    return null;
}

// ---- saved vhost parsing ------------------------------------------------------
// Extract the useful fields out of a generated proxy vhost file.
function vhost_info(string $path): array {
    $c = (string)@file_get_contents($path);
    preg_match_all('/<VirtualHost \*:(\d+)>/', $c, $pm);
    preg_match_all('/^\s*Server(?:Name|Alias)\s+(.+)/mi', $c, $nm);
    $names = [];
    foreach ($nm[1] ?? [] as $line) {
        foreach (preg_split('/\s+/', trim($line)) as $t) {
            if ($t !== '') $names[] = strtolower($t);
        }
    }
    preg_match('/ProxyPass\s+\/\s+(\S+)\//', $c, $pp);
    return [
        'name'     => basename($path, '.conf'),
        'hostname' => $names[0] ?? '',
        'names'    => $names,
        'backend'  => rtrim($pp[1] ?? '', '/'),
        'ports'    => array_values(array_unique($pm[1] ?? [])),
        'auth'     => str_contains($c, 'AuthUserFile'),
    ];
}
function vhost_list(): array {
    return array_map('vhost_info', glob(VHOSTS_DIR . '/*.conf') ?: []);
}

// ---- gate basic-auth users -----------------------------------------------------
// .htpasswd-gate lines are user:hash (Apache authn_file format). Per-user
// comments live in a PHP-managed sidecar — Apache never reads it.
function gate_users(): array {
    $users = [];
    foreach (@file(GATE_AUTH, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: [] as $l) {
        [$u, $h] = array_pad(explode(':', $l, 2), 2, '');
        if ($u !== '' && $h !== '') $users[$u] = $h;
    }
    return $users;
}
function gate_users_save(array $users): void {
    $out = '';
    foreach ($users as $u => $h) $out .= "$u:$h\n";
    file_put_contents(GATE_AUTH . '.tmp', $out, LOCK_EX);
    chmod(GATE_AUTH . '.tmp', 0640);
    rename(GATE_AUTH . '.tmp', GATE_AUTH);
}
function gate_meta(): array {
    $m = [];
    foreach (@file(GATE_META, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: [] as $l) {
        [$u, $c] = array_pad(explode('|', $l, 2), 2, '');
        if ($u !== '') $m[$u] = $c;
    }
    return $m;
}
function gate_meta_save(array $m): void {
    $out = '';
    foreach ($m as $u => $c) $out .= "$u|$c\n";
    file_put_contents(GATE_META . '.tmp', $out, LOCK_EX);
    rename(GATE_META . '.tmp', GATE_META);
}

// ---- whitelist audit ------------------------------------------------------------
// Append-only log of who added/removed what. Written by the admin UI and the
// Access Portal page (basic-auth user), one line per event.
function audit_log(string $actor, string $action, string $ip, string $detail = '',
                   string $from = '', string $status = 'success'): void {
    $actor  = str_replace(['|', "\r", "\n"], '-', $actor);
    $from   = str_replace(['|', "\r", "\n"], '-', $from ?: '-');
    $detail = str_replace(["\r", "\n"], ' ', $detail);
    // Always log CIDR form so the column reads consistently (1.1.1.1 -> /32).
    if ($ip !== '' && !str_contains($ip, '/')) {
        $ip .= str_contains($ip, ':') ? '/128' : '/32';
    }
    is_dir(LOGS_DIR . '/audit') || @mkdir(LOGS_DIR . '/audit', 0770, true);
    @file_put_contents(LOGS_DIR . '/audit/whitelist-audit.log',
        date('c') . " | $actor | $action | $ip | $from | $status | $detail\n", FILE_APPEND | LOCK_EX);
}

// ---- cert lineages -------------------------------------------------------------
// DNS names a cert covers: CN + SAN entries, decoded once per lineage.
function cert_names(string $lineage_dir): array {
    $pem = @file_get_contents("$lineage_dir/cert.pem");
    if ($pem === false || !($x = openssl_x509_parse($pem))) return [];
    $names = [];
    if (!empty($x['subject']['CN'])) $names[] = $x['subject']['CN'];
    foreach (explode(',', $x['extensions']['subjectAltName'] ?? '') as $san) {
        $san = trim($san);
        if (stripos($san, 'DNS:') === 0) $names[] = substr($san, 4);
    }
    return array_unique($names);
}

// Find the installed lineage whose cert covers $host (exact or one-label
// wildcard match). Returns the lineage dir basename or ''.
function cert_lineage_for(string $host): string {
    foreach (glob(CONFIG_DIR . '/letsencrypt/live/*', GLOB_ONLYDIR) ?: [] as $d) {
        foreach (cert_names($d) as $n) {
            if (strcasecmp($n, $host) === 0) return basename($d);
            if (str_starts_with($n, '*.')
                && strcasecmp(substr($host, -strlen($n) + 1), substr($n, 1)) === 0
                && substr_count($host, '.') === substr_count($n, '.')) return basename($d);
        }
    }
    return '';
}

// Best-effort host IP: the address used to reach this UI is, on a LAN
// deployment, the very IP the router/backends should point at.
function detect_host_ip(): string {
    $cand = preg_replace('/:\d+$/', '', trim($_SERVER['HTTP_HOST'] ?? '', '[]'));
    return (filter_var($cand, FILTER_VALIDATE_IP)
        && !in_array($cand, ['127.0.0.1', '::1'], true)) ? $cand : '';
}

// ---- layout -----------------------------------------------------------------
function page_head(string $title): void {
    $csrf = esc(csrf_token());
    echo <<<HTML
<!doctype html><html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>GateD » {$title}</title>
<link rel="icon" type="image/svg+xml"
 href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24'%3E%3Cpath fill='%232563eb' d='M12 2.4 20 5.3v6.4c0 4.9-3.3 8.3-8 9.9-4.7-1.6-8-5-8-9.9V5.3Z'/%3E%3Cpath stroke='%23dbeafe' stroke-width='1.4' stroke-linecap='round' d='M8.3 8.2v7M12 7v9M15.7 8.2v7M7 11.6h10'/%3E%3C/svg%3E">
<link href="assets/fonts.css" rel="stylesheet">
<style>
body{font-family:'Source Sans Pro',system-ui,-apple-system,sans-serif;margin:0;
  color:rgba(255,255,255,.85);font-weight:300;min-height:100vh;
  background:
   radial-gradient(ellipse at 18% 8%,  rgba(59,89,120,.28) 0%, transparent 55%),
   radial-gradient(ellipse at 82% 92%, rgba(46,66,88,.22) 0%, transparent 55%),
   radial-gradient(ellipse at 50% 50%, rgba(20,24,28,.55) 0%, rgba(12,14,17,.75) 100%),
   #101318;
  background-attachment:fixed}
nav{background:rgba(16,19,23,.72);backdrop-filter:blur(14px);
  border-bottom:1px solid rgba(255,255,255,.12);
  padding:.7rem 1.2rem;display:flex;gap:.5rem;flex-wrap:wrap;align-items:center}
nav a{color:rgba(255,255,255,.65);text-decoration:none;font-size:.9rem}
nav a:hover{color:#fff}
main{max-width:960px;margin:2rem auto;padding:0 1rem}
h1{font-size:1.5rem;font-weight:300;text-transform:uppercase;
  letter-spacing:.3rem;text-align:center;padding-bottom:.9rem;margin:.5rem 0 1.4rem;
  border-bottom:1px solid rgba(255,255,255,.15)}
h2{font-size:.85rem;font-weight:400;text-transform:uppercase;letter-spacing:.2rem;
  color:rgba(255,255,255,.6);margin:1.8rem 0 .7rem}
h3{font-weight:400;letter-spacing:.1rem}
.card{background:rgba(20,24,28,.72);backdrop-filter:blur(14px);
  border:1px solid rgba(255,255,255,.12);border-radius:.25rem;
  padding:1.1rem 1.35rem;margin:1.1rem 0}
label{display:block;margin:.7rem 0 .25rem;font-size:.78rem;
  text-transform:uppercase;letter-spacing:.12rem;color:rgba(255,255,255,.55)}
input[type=text],input[type=password],input[type=number],textarea,select{
  width:100%;box-sizing:border-box;background:rgba(0,0,0,.35);color:#fff;
  border:1px solid rgba(255,255,255,.18);border-radius:.25rem;
  padding:.5rem .6rem;font-size:.9rem;font-weight:300}
input:focus,textarea:focus,select:focus{outline:none;border-color:rgba(255,255,255,.45)}
input:disabled,select:disabled{opacity:.45}
textarea{font-family:ui-monospace,monospace}
button,.btn{background:transparent;color:rgba(255,255,255,.85);cursor:pointer;
  border:1px solid rgba(255,255,255,.35);border-radius:.25rem;
  padding:.55rem 1.15rem;font-size:.72rem;text-transform:uppercase;
  letter-spacing:.15rem;text-decoration:none;display:inline-block;
  transition:background .2s,border-color .2s}
button:hover,.btn:hover{background:rgba(255,255,255,.08);border-color:#fff}
button.danger{border-color:rgba(248,113,113,.55);color:#f87171}
button.danger:hover{background:rgba(220,38,38,.18);border-color:#f87171}
button.secondary,.btn.secondary{border-color:rgba(255,255,255,.22);
  color:rgba(255,255,255,.65)}
button:disabled,.btn:disabled{opacity:.4;cursor:default}
button:disabled:hover{background:transparent;border-color:rgba(255,255,255,.35)}
table{width:100%;border-collapse:collapse;font-size:.85rem}
th,td{text-align:left;padding:.4rem .55rem;border-bottom:1px solid rgba(255,255,255,.1)}
th{color:rgba(255,255,255,.5);font-weight:400;text-transform:uppercase;
  font-size:.68rem;letter-spacing:.14rem}
pre{background:rgba(0,0,0,.4);border:1px solid rgba(255,255,255,.12);
  border-radius:.25rem;padding:.75rem;overflow:auto;font-size:.8rem;
  color:rgba(255,255,255,.75)}
code{color:rgba(255,255,255,.85)}
.flash{position:fixed;right:1rem;bottom:1rem;z-index:98;padding:.55rem .9rem;
  border-radius:.25rem;font-size:.82rem;backdrop-filter:blur(10px);
  border:1px solid rgba(255,255,255,.15);max-width:24rem;
  box-shadow:0 6px 24px rgba(0,0,0,.55);transition:opacity .5s ease}
.flash.ok{background:rgba(20,83,45,.75)}.flash.err{background:rgba(127,29,29,.75)}
.flash a{color:#bbf7d0;text-decoration:underline}
.hint{font-size:.82rem;color:rgba(255,255,255,.5);margin:.25rem 0 .6rem;font-weight:300}
.warn{background:rgba(251,191,36,.07);border:1px solid rgba(251,191,36,.35);
  border-radius:.25rem;padding:.65rem .95rem;font-size:.85rem;margin:.65rem 0;
  color:rgba(222,208,175,.85)}
.warn strong{color:rgba(251,191,36,.95);font-weight:400}
.warn a{color:#fdba74;text-decoration:underline}
.badge{display:inline-block;border:1px solid rgba(255,255,255,.2);border-radius:1rem;
  padding:.1rem .6rem;font-size:.7rem;margin-left:.4rem;color:rgba(255,255,255,.7)}
nav .brand{color:#fff;text-decoration:none;display:flex;align-items:center;
  gap:.45rem;margin-right:.9rem;font-weight:400;letter-spacing:.2rem;
  text-transform:uppercase;font-size:.95rem}
nav a.tab{color:rgba(255,255,255,.6);text-decoration:none;font-size:.82rem;
  padding:.15rem .8rem;letter-spacing:.05rem}
nav a.tab:hover{color:#fff}
nav a.tab + a.tab{border-left:1px solid rgba(255,255,255,.15)}
nav a.deploy{color:#fdba74;border:1px solid rgba(253,186,116,.5);
  border-radius:.25rem;padding:.35rem .9rem;font-weight:400;
  font-size:.72rem;text-transform:uppercase;letter-spacing:.12rem}
nav a.deploy:hover{background:rgba(253,186,116,.12);border-color:#fdba74;color:#fdba74}
nav a.gatepg{color:#86efac;border:1px solid rgba(134,239,172,.5);
  border-radius:.25rem;padding:.35rem .9rem;font-weight:400;
  font-size:.72rem;text-transform:uppercase;letter-spacing:.12rem}
nav a.gatepg:hover{background:rgba(134,239,172,.12);border-color:#86efac;color:#86efac}
nav a.logoutbtn{color:#f87171;border:1px solid rgba(248,113,113,.45);
  border-radius:.25rem;padding:.35rem .9rem;text-decoration:none;
  font-size:.72rem;text-transform:uppercase;letter-spacing:.12rem}
nav a.logoutbtn:hover{background:rgba(248,113,113,.12);border-color:#f87171;color:#f87171}
.info{display:inline-block;width:1rem;height:1rem;line-height:1rem;text-align:center;
  border-radius:50%;border:1px solid rgba(255,255,255,.3);color:rgba(255,255,255,.55);
  font-size:.65rem;cursor:help;margin-left:.35rem;vertical-align:middle}
.info:hover{border-color:#fff;color:#fff}
#applyToast{position:fixed;bottom:1rem;right:1rem;background:rgba(16,19,23,.85);
  backdrop-filter:blur(10px);border:1px solid rgba(96,165,250,.5);
  border-left:3px solid #60a5fa;border-radius:.25rem;
  padding:.55rem .9rem;font-size:.82rem;display:none;z-index:99;
  box-shadow:0 6px 24px rgba(0,0,0,.55);color:rgba(255,255,255,.8)}
</style></head><body>
<div id="applyToast">Applying &mdash; apache reload&hellip;</div>
<script>
document.addEventListener('submit', function(e){
  var f = e.target;
  if (f && f.tagName === 'FORM' && f.hasAttribute('data-apply')) {
    document.getElementById('applyToast').style.display = 'block';
  }
});
</script>
HTML;
    // Shield + portcullis mark — a gate that's also the filter.
    $logo = '<svg width="20" height="20" viewBox="0 0 24 24" fill="none" aria-hidden="true">'
          . '<path d="M12 2.4 20 5.3v6.4c0 4.9-3.3 8.3-8 9.9-4.7-1.6-8-5-8-9.9V5.3Z" '
          . 'stroke="rgba(255,255,255,.85)" stroke-width="1.4" fill="rgba(96,165,250,.15)"/>'
          . '<path d="M8.3 8.2v7M12 7v9M15.7 8.2v7M7 11.6h10" '
          . 'stroke="rgba(255,255,255,.7)" stroke-width="1.2" stroke-linecap="round"/></svg>';
    if (logged_in()) {
        echo '<nav><a class="brand" href="index.php">' . $logo . 'GateD</a>';
        foreach ([
            'index.php'     => 'Dashboard',
            'whitelist.php' => 'Whitelist',
            'settings.php'  => 'Settings',
            'forwards.php'  => 'Port forwards',
            'vhosts.php'    => 'HTTP/S vhosts',
            'certbot.php'   => 'TLS / certbot',
            'ddns.php'      => 'Dynamic DNS',
            'cron.php'      => 'Cron',
            'api.php'       => 'API',
            'logs.php'      => 'Logs',
            'system.php'    => 'System',
        ] as $f => $label) {
            echo '<a class="tab" href="' . $f . '">' . $label . '</a>';
        }
        echo '<a class="deploy" style="margin-left:auto" href="deploy.php">Firewall &amp; Docker</a>';
        // GateD answers on its HTTPS port for whatever host you reach it by — reuse
        // the same host (IP or name) this admin session is using.
        $feHost = preg_replace('/:\d+$/', '', trim($_SERVER['HTTP_HOST'] ?? '', '[]'));
        if ($feHost === '') $feHost = conf_get('GATE_HOSTNAME');
        if ($feHost !== '') {
            $gp = conf_get('GATE_HTTPS_PORT', '5443');
            $gp = $gp === '443' ? '' : ':' . $gp;
            echo '<a class="gatepg" href="https://' . esc($feHost) . $gp . '/" '
               . 'target="_blank" rel="noopener" '
               . 'title="The Access Portal — the public page where visitors whitelist their IP">Access Portal</a>';
        }
        echo '<a class="logoutbtn" href="login.php?logout=1">logout</a></nav>';
    } else {
        echo '<nav><span class="brand">' . $logo . 'GateD</span></nav>';
    }
    echo '<main>';
    flash_render();
}
function page_foot(): void {
    // Stack any .flash banners at top-right and fade each after a few
    // seconds — feedback without pushing page content around.
    echo <<<'JS'
<script>
(function(){
  var els = document.querySelectorAll('.flash');
  for (var i = 0; i < els.length; i++) {
    (function(el, i){
      el.style.bottom = (1 + i * 3.2) + 'rem';
      if (el.classList.contains('persist')) return;   // stays until navigation
      setTimeout(function(){
        el.style.opacity = '0';
        setTimeout(function(){ el.remove(); }, 600);
      }, 4500 + i * 700);
    })(els[i], i);
  }
})();
</script>
</main></body></html>
JS;
}

function flash_emit(array $e): void {
    [$m, $o, $r] = $e;
    if ($r) { echo $m; return; }
    echo '<div class="flash ' . ($o ? 'ok' : 'err') . '">' . esc($m) . '</div>';
}
// POST handlers queue flashes into the session so Post/Redirect/Get keeps
// them; page_head() drains the queue, so a non-redirected POST still shows
// them in its own render.
function flash(string $msg, bool $ok = true, bool $raw = false): void {
    $e = [$msg, $ok, $raw];
    if (($_SERVER['REQUEST_METHOD'] ?? 'GET') === 'POST') { $_SESSION['flash'][] = $e; return; }
    flash_emit($e);
}
function flash_render(): void {
    foreach ($_SESSION['flash'] ?? [] as $e) flash_emit($e);
    unset($_SESSION['flash']);
}

// Label with a hover "?" tooltip.
function label(string $text, string $tip = ''): void {
    echo '<label>' . esc($text);
    if ($tip !== '') {
        echo '<span class="info" title="' . esc($tip) . '">?</span>';
    }
    echo '</label>';
}

// Login event log — same format/file as the Access Portal's auth log.
function auth_log(string $src, string $ip, ?string $user, string $result): void {
    $ip   = str_replace(['|', "\r", "\n"], '-', $ip);
    $user = str_replace(['|', "\r", "\n"], '-', $user ?: '-');
    @file_put_contents(LOGS_DIR . '/auth.log',
        date('c') . " | $src | $ip | $user | $result\n",
        FILE_APPEND | LOCK_EX);
}

// flash + reminder to sync the compose ports and router NAT after changes
// that affect published/forwarded surface.
function flash_apply(string $msg, bool $ok = true, bool $remind = true): void {
    flash($msg, $ok);
    if ($ok && $remind) {
        flash('<div class="flash ok persist">Config changed — check '
           . '<a href="deploy.php">Firewall &amp; Docker</a> for the publish '
           . 'list and router NAT entries this requires.</div>', true, true);
    }
}
