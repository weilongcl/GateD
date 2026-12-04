<?php
declare(strict_types=1);

/**
 * Portal auth + per-visitor rate limit — implemented here instead of Apache
 * basic-auth so FAILED attempts are visible (Apache would 401 them before
 * PHP ever ran). Same htpasswd file, same bcrypt hashes, same browser popup.
 *
 * Policy per real client IP (CF-Connecting-IP): the first 3 failed attempts
 * in a rolling hour are free; up to 5 more are allowed; beyond that -> 429.
 * Counters live in shm/tmp — deliberately volatile, reboots clear them.
 */
$GATE_HTPASSWD = '/etc/apache2/.htpasswd-gate';
$RL_DIR        = '/dev/shm/gate-portal-rl';
$RL_FREE       = 3;    // failures that never count against the rate limit
$RL_HOURLY     = 5;    // rate-limited failures allowed per rolling hour
$RL_WINDOW     = 3600;

require_once __DIR__ . '/portal-lib.php';

header('X-Robots-Tag: noindex, nofollow');   // the portal should never be indexed
header('X-Content-Type-Options: nosniff');
header('X-Frame-Options: DENY');
header('Referrer-Policy: no-referrer');
header('Strict-Transport-Security: max-age=15552000');
header("Content-Security-Policy: default-src 'none'; style-src 'self' 'unsafe-inline'; font-src 'self'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'");
header('Cache-Control: no-store');   // the page embeds the CSRF token — never cacheable

$gateUser = $_SERVER['PHP_AUTH_USER'] ?? null;
$gatePass = $_SERVER['PHP_AUTH_PW']   ?? null;
$authed   = false;
if ($gateUser !== null && is_readable($GATE_HTPASSWD)) {
    foreach (file($GATE_HTPASSWD, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) as $cred) {
        [$u, $h] = explode(':', $cred, 2) + [null, null];
        if ($u === $gateUser && $h && password_verify($gatePass, $h)) {
            $authed = true;
            break;
        }
    }
}
if (!$authed) {
    $rlIp   = get_client_ip();
    $deny   = false;
    if ($rlIp !== null) {
        $file  = $RL_DIR . '/' . sha1($rlIp) . '.json';
        $now   = time();
        $fails = is_readable($file)
            ? array_values(array_filter(
                (array)json_decode((string)file_get_contents($file), true),
                fn($t) => $now - (int)$t < $RL_WINDOW))
            : [];
        $deny = count($fails) >= ($RL_FREE + $RL_HOURLY);
        if (!$deny) {
            $fails[] = $now;
            @mkdir($RL_DIR, 0700, true);
            @file_put_contents($file, json_encode($fails), LOCK_EX);
        }
    }
    if ($deny) {
        gate_auth_log($rlIp ?? '-', $gateUser, 'rate-limited');
        header('HTTP/1.1 429 Too Many Requests');
        header('Content-Type: text/plain; charset=utf-8');
        exit("Too many failed attempts — try again later.\n");
    }
    gate_auth_log($rlIp ?? '-', $gateUser, 'fail');
    header('WWW-Authenticate: Basic realm="Restricted"');
    header('HTTP/1.1 401 Unauthorized');
    header('Content-Type: text/plain; charset=utf-8');
    exit("Authentication required.\n");
}
// Downstream code (incl. the audit log) keys on REMOTE_USER — populate it
// as Apache would have.
$_SERVER['REMOTE_USER'] = $gateUser;

session_set_cookie_params([
    'lifetime' => 0,
    'path'     => '/',
    'secure'   => true,
    'httponly' => true,
    'samesite' => 'Lax',
]);
session_start();
// Basic auth re-sends credentials on every request — log the login once per
// session, not per page load.
if (empty($_SESSION['auth_logged'])) {
    $_SESSION['auth_logged'] = true;
    gate_auth_log(get_client_ip() ?? '-', $gateUser, 'ok');
}

/**
 * CSRF token handling
 */
if (empty($_SESSION['csrf_token'])) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}

// Client IP detection lives in portal-lib.php — edge headers are trusted
// only when the TCP peer is inside the persisted CDN edge ranges.

/**
 * The container's default gateway from /proc/net/route (hex, little-endian).
 * In docker this is the bridge gateway — host-originated and (on
 * userland-proxy platforms like Docker Desktop) ALL proxied client traffic
 * appears to come from it.
 */
function container_gateway(): ?string
{
    foreach (@file('/proc/net/route') ?: [] as $line) {
        $f = preg_split('/\s+/', trim($line));
        if (count($f) > 2 && $f[1] === '00000000' && ctype_xdigit($f[2])) {
            return implode('.', array_map('hexdec', array_reverse(str_split($f[2], 2))));
        }
    }
    return null;
}


/**
 * Is $ip covered by an always-allowed range (LAN_CIDR/EXTRA_CIDRS or the
 * v6 pair)? Those sources pass GateD regardless — whitelisting them is
 * a no-op the visitor should not bother with.
 */
function ip_is_protected(string $ip): bool
{
    $keys = str_contains($ip, ':')
        ? ['LAN6_CIDRS', 'EXTRA6_CIDRS']
        : ['LAN_CIDR', 'EXTRA_CIDRS'];
    foreach ($keys as $k) {
        foreach (preg_split('/[\s,]+/', trim((string)gate_config($k))) as $c) {
            if ($c !== '' && ip_in_cidr($ip, $c)) return true;
        }
    }
    return false;
}


$clientIp      = get_client_ip();
$clientIpValid = $clientIp !== null;
// Whitelisting the docker gateway is dangerous on userland-proxy platforms:
// every proxied client shares that source IP, so GateD opens to all.
$clientIsGateway = $clientIpValid && $clientIp === container_gateway();
// Always-allowed ranges (LAN/extra CIDRs) pass without whitelist entries —
// posting a duration from one changes nothing.
$clientIsProtected = $clientIpValid && ip_is_protected($clientIp);

// The hidden ?permanent=1 admin option only functions when enabled in
// /etc/gated.conf (ALLOW_PERMANENT=yes). Otherwise the flag is
// ignored entirely — the radio is not rendered and forged POSTs reject.
$allowPermanent = (($_GET['permanent'] ?? '') === '1')
    && gate_config('ALLOW_PERMANENT') === 'yes';

$message = '';
$error   = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $postedToken = $_POST['csrf_token'] ?? '';
    if (!hash_equals($_SESSION['csrf_token'], $postedToken)) {
        $error = 'Invalid request token. Please refresh the page and try again.';
    } elseif (!$clientIpValid) {
        $error = 'Could not determine a valid client IP.';
    } elseif ($clientIsProtected) {
        $error = 'This IP is inside an always-allowed range; whitelisting it changes nothing.';
    } else {
        $durationKey = $_POST['duration'] ?? '';

        $validDurations = [
            '1h'  => '1 hour',
            '12h' => '12 hours',
            '24h' => '24 hours',
            '2w'  => '2 weeks',
            '1m'  => '1 month',
            '6m'  => '6 months',
            'off' => 'off',
        ];

        if ($durationKey === 'permanent' && !$allowPermanent) {
            $error = 'Invalid duration selected.';
        } elseif ($durationKey !== 'permanent' && !array_key_exists($durationKey, $validDurations)) {
            $error = 'Invalid duration selected.';
        } else {
            $durationStr = $durationKey === 'permanent'
                ? 'permanent'
                : $validDurations[$durationKey];

            $scriptPath = '/usr/local/sbin/ip-whitelist.sh';

            if ($durationKey === 'off') {
                $cmd = sprintf(
                    'sudo %s remove %s',
                    escapeshellarg($scriptPath),
                    escapeshellarg($clientIp)
                );
            } elseif ($durationKey === 'permanent') {
                $cmd = sprintf(
                    'sudo %s permanent %s',
                    escapeshellarg($scriptPath),
                    escapeshellarg($clientIp)
                );
            } else {
                $cmd = sprintf(
                    'sudo %s add %s %s',
                    escapeshellarg($scriptPath),
                    escapeshellarg($clientIp),
                    escapeshellarg($durationStr)
                );
            }

            $output = [];
            $ret    = 0;

            error_log('ip-whitelist: executing command: ' . $cmd);

            exec($cmd . ' 2>&1', $output, $ret);

            error_log('ip-whitelist: exit code: ' . $ret);
            if (!empty($output)) {
                error_log('ip-whitelist: output: ' . implode(" | ", $output));
            }

            if ($ret === 0) {
                $actor  = str_replace(['|', "\n"], '-', $_SERVER['REMOTE_USER'] ?? 'gate-user');
                $act    = $durationKey === 'off' ? 'remove'
                        : ($durationKey === 'permanent' ? 'add-permanent' : 'add-timed');
                $joined = implode(' ', $output);
                $status = str_contains($joined, 'Already whitelisted') ? 'failed: duplicate'
                        : (str_contains($joined, 'Replacing existing timed entry') ? 'success: replaced previous' : 'success');
                whitelist_audit_log($actor, $act, $clientIp, $clientIp, $status,
                    $durationKey === 'off' ? '' : $durationStr);
                if ($durationKey === 'off') {
                    $message = "Access removed for IP: {$clientIp}";
                } elseif ($durationKey === 'permanent') {
                    $message = "Access allowed permanently for IP: {$clientIp}";
                } else {
                    $message = "Access allowed for IP: {$clientIp} for {$durationStr}";
                }
            } else {
                $error = "Error applying firewall rule.";
            }
        }
    }
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <title>Access Control</title>
    <meta name="viewport" content="width=device-width, initial-scale=1">

    <!-- All assets local — the portal must never pull from a CDN: it sits
         behind basic auth, and an external fetch would leak the visit. -->
    <link href="assets/bootstrap.min.css" rel="stylesheet">
    <link href="assets/fonts.css" rel="stylesheet">
    <link rel="icon" type="image/svg+xml"
     href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24'%3E%3Cpath fill='%232563eb' d='M12 2.4 20 5.3v6.4c0 4.9-3.3 8.3-8 9.9-4.7-1.6-8-5-8-9.9V5.3Z'/%3E%3Cpath stroke='%23dbeafe' stroke-width='1.4' stroke-linecap='round' d='M8.3 8.2v7M12 7v9M15.7 8.2v7M7 11.6h10'/%3E%3C/svg%3E">
    <style>
        body {
            font-family: 'Source Sans Pro', system-ui, -apple-system, sans-serif;
            font-weight: 300;
            color: rgba(255,255,255,.85);
            min-height: 100vh;
            display: flex;
            align-items: center;
            justify-content: center;
            padding: 1rem;
            background:
                radial-gradient(ellipse at 18% 8%,  rgba(59,89,120,.28) 0%, transparent 55%),
                radial-gradient(ellipse at 82% 92%, rgba(46,66,88,.22) 0%, transparent 55%),
                radial-gradient(ellipse at 50% 50%, rgba(20,24,28,.55) 0%, rgba(12,14,17,.75) 100%),
                #101318;
            background-attachment: fixed;
        }
        .card {
            max-width: 420px;
            width: 100%;
            background: rgba(20,24,28,.72);
            /* Bootstrap 5.3's .card sets color:var(--bs-body-color) — near-black
               on our dark card; must re-declare or unstyled text is invisible. */
            color: rgba(255,255,255,.85);
            backdrop-filter: blur(14px);
            border: 1px solid rgba(255,255,255,.12);
            border-radius: 0.25rem;
        }
        .card-body { padding: 1.15rem 1.4rem; }
        .card-header {
            background: transparent;
            border-bottom: 1px solid rgba(255,255,255,.15);
            color: rgba(255,255,255,.85);
            text-align: center;
            text-transform: uppercase;
            letter-spacing: 0.3rem;
            font-weight: 300;
            padding: 1.1rem 1rem;
        }
        .card-header .h5 { letter-spacing: 0.3rem; font-weight: 300; }
        .btn {
            border-radius: 0.25rem;
            text-transform: uppercase;
            letter-spacing: 0.15rem;
            font-size: 0.72rem;
            font-weight: 400;
        }
        .btn-primary {
            background: transparent;
            border: 1px solid rgba(255,255,255,.35);
            color: rgba(255,255,255,.85);
        }
        .btn-primary:hover, .btn-primary:focus {
            background: rgba(255,255,255,.08);
            border-color: #fff;
            color: #fff;
        }
        .btn-primary:disabled { opacity: .45; }
        .ip-display {
            font-family: ui-monospace, monospace;
            background: rgba(0,0,0,.4);
            padding: 0.5rem 0.75rem;
            border-radius: 0.25rem;
            border: 1px solid rgba(255,255,255,.15);
            color: rgba(255,255,255,.85);
            text-align: center;
        }
        .alert {
            border-radius: 0.25rem;
            font-size: 0.85rem;
            line-height: 1.55;
            padding: 0.85rem 1rem 0.85rem 1.1rem;
            text-align: left;
        }
        .alert-warning {
            background: rgba(251,191,36,.06);
            border: 1px solid rgba(251,191,36,.28);
            border-left: 3px solid rgba(251,191,36,.75);
            color: rgba(230,222,203,.85);
        }
        .alert-warning strong {
            display: block;
            color: rgba(251,191,36,.95);
            font-weight: 400;
            letter-spacing: 0.05rem;
            margin-bottom: 0.35rem;
        }
        .alert-warning em { color: rgba(245,235,210,.9); font-style: normal; }
        .alert-danger {
            background: rgba(248,113,113,.06);
            border: 1px solid rgba(248,113,113,.28);
            border-left: 3px solid rgba(248,113,113,.75);
            color: rgba(238,220,215,.85);
        }
        .alert-success {
            background: rgba(74,222,128,.06);
            border: 1px solid rgba(74,222,128,.28);
            border-left: 3px solid rgba(74,222,128,.75);
            color: rgba(215,235,220,.85);
        }
        .duration-group legend {
            text-transform: uppercase;
            letter-spacing: 0.14rem;
            font-size: 0.7rem;
            color: rgba(255,255,255,.55);
        }
        .duration-group label {
            display: block;
            margin-bottom: 0.35rem;
            font-weight: 300;
            color: rgba(255,255,255,.75);
        }
        .duration-group input[type="radio"] {
            margin-right: 0.4rem;
        }
        fieldset:disabled label { opacity: .45; }
    </style>
</head>
<body>
<div class="card shadow-lg">
    <div class="card-header">
        <h1 class="h5 mb-0">Access Control</h1>
    </div>
    <div class="card-body">
        <p class="mb-2">Your detected IP:</p>
        <p class="ip-display mb-3">
            <?php echo $clientIpValid ? htmlspecialchars($clientIp, ENT_QUOTES, 'UTF-8') : 'Unknown'; ?>
        </p>

        <?php if ($clientIsGateway): ?>
            <div class="alert alert-warning mb-3">
                <strong>Access requests are disabled from this address.</strong>
                You are connecting through the Docker gateway, which on
                macOS/Windows Docker Desktop is shared by every visitor;
                whitelisting it would open GateD to everyone. Ask the
                admin to whitelist your real IP instead. (On a Linux host
                this only affects connections from the host itself.)
            </div>
        <?php endif; ?>

        <?php if ($clientIsProtected): ?>
            <div class="alert alert-warning mb-3">
                <strong>Whitelisting is unnecessary from this address.</strong>
                Your IP is inside an always-allowed range (the LAN or an
                extra CIDR set by the admin), so devices there already pass
                GateD automatically. This notice disappears when you
                visit from an address outside those ranges — your WAN IP.
            </div>
        <?php endif; ?>

        <?php if ($error): ?>
            <div class="alert alert-danger mb-3">
                <?php echo htmlspecialchars($error, ENT_QUOTES, 'UTF-8'); ?>
            </div>
        <?php endif; ?>

        <?php if ($message): ?>
            <div class="alert alert-success mb-3">
                <?php echo htmlspecialchars($message, ENT_QUOTES, 'UTF-8'); ?>
            </div>
        <?php endif; ?>

        <?php if ($clientIpValid): ?>
            <form method="post" class="mt-3">
                <input type="hidden" name="csrf_token"
                       value="<?php echo htmlspecialchars($_SESSION['csrf_token'], ENT_QUOTES, 'UTF-8'); ?>">

                <fieldset class="mb-3 duration-group" <?php echo ($clientIsGateway || $clientIsProtected) ? 'disabled' : ''; ?>>
                    <legend class="h6 mb-2">Select access duration:</legend>

                    <label>
                        <input type="radio" name="duration" value="1h" checked>
                        Allow for 1 hour
                    </label>
                    <label>
                        <input type="radio" name="duration" value="12h">
                        Allow for 12 hours
                    </label>
                    <label>
                        <input type="radio" name="duration" value="24h">
                        Allow for 24 hours
                    </label>
                    <label>
                        <input type="radio" name="duration" value="2w">
                        Allow for 2 weeks
                    </label>
                    <label>
                        <input type="radio" name="duration" value="1m">
                        Allow for 1 month
                    </label>
                    <label>
                        <input type="radio" name="duration" value="6m">
                        Allow for 6 months
                    </label>
                    <label class="mt-2 text-danger fw-semibold">
                        <input type="radio" name="duration" value="off">
                        Disable all access for this IP
                    </label>

                    <?php if ($allowPermanent): ?>
                    <label class="mt-2 text-warning fw-semibold">
                        <input type="radio" name="duration" value="permanent">
                        Allow permanently (no expiry)
                    </label>
                    <?php endif; ?>
                </fieldset>

                <div class="d-flex gap-2">
                    <button type="submit" class="btn btn-primary flex-grow-1"
                            <?php echo ($clientIsGateway || $clientIsProtected) ? 'disabled' : ''; ?>>
                        <?php echo ($clientIsGateway || $clientIsProtected) ? 'Unavailable from this address' : 'Apply'; ?>
                    </button>
                </div>
            </form>
        <?php else: ?>
            <p class="text-warning mt-3">
                A valid client IP could not be determined from the request. Please check proxy configuration.
            </p>
        <?php endif; ?>
    </div>
</div>
</body>
</html>
