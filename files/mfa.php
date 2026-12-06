<?php
declare(strict_types=1);

/**
 * Manage MFA — second page of the Access Portal, linked from the portal's
 * tab row for credentials that have MFA enabled. Shows the enrolled TOTP
 * secret as a QR + copyable text (for adding another OTP device), and lets
 * the user reset MFA to a fresh secret behind a warning prompt.
 */
require_once __DIR__ . '/portal-lib.php';

header('X-Robots-Tag: noindex, nofollow');
header('X-Content-Type-Options: nosniff');
header('X-Frame-Options: DENY');
header('Referrer-Policy: no-referrer');
header('Strict-Transport-Security: max-age=15552000');
header("Content-Security-Policy: default-src 'none'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; font-src 'self'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'");
header('Cache-Control: no-store');

$gateUser = gate_portal_require_auth();
$clientIp = get_client_ip();

if (empty($_SESSION['csrf_token'])) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}

$uAttr   = gate_attrs()[$gateUser] ?? [];
$mfaOn   = !empty($uAttr['mfa']);
$secret  = (string)($uAttr['secret'] ?? '');
$message = '';
$error   = '';

// Forced-reset and not-yet-enrolled flows belong to index.php — anyone who
// lands here in those states gets handed back.
if (!empty($uAttr['must_reset']) || ($mfaOn && $secret === '')) {
    header('Location: index.php');
    exit;
}
// The enrolled secret is displayed below — it must not be reachable with a
// password alone. Sessions that haven't passed the TOTP gate yet are sent
// through index.php's verify step first.
if ($mfaOn && ($_SESSION['mfa_ok'] ?? null) !== $gateUser) {
    header('Location: index.php');
    exit;
}

if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['mfa_reset'])) {
    if (!hash_equals($_SESSION['csrf_token'], $_POST['csrf_token'] ?? '')) {
        $error = 'Invalid request token. Please refresh the page and try again.';
    } elseif ($mfaOn) {
        // Confirmed reset: the old secret stops working NOW — the warning
        // modal already told the user to set the new one up this session.
        gate_attrs_update(function(array &$a) use ($gateUser) {
            $a[$gateUser]['secret']    = gate_totp_new_secret();
            $a[$gateUser]['last_totp'] = -1;
        });
        portal_user_log($gateUser, $clientIp ?? '-', $gateUser, 'mfa-reset');
        header('Location: mfa.php?rotated=1');
        exit;
    }
}
if (($_GET['rotated'] ?? '') === '1') {
    $message = 'MFA was reset — the previous code no longer works. Scan the new code before leaving this session.';
    $secret  = (string)(gate_attrs()[$gateUser]['secret'] ?? '');
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <title>Manage MFA</title>
    <meta name="viewport" content="width=device-width, initial-scale=1">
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
        .btn-danger {
            background: transparent;
            border: 1px solid rgba(248,113,113,.55);
            color: #f87171;
        }
        .btn-danger:hover { background: rgba(220,38,38,.18); border-color: #f87171; }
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
        .portal-tabs {
            display: flex; gap: .5rem; justify-content: center;
            padding-top: .8rem;
        }
        .tabbtn {
            font-size: 0.62rem; letter-spacing: 0.12rem; text-transform: uppercase;
            color: rgba(255,255,255,.6); text-decoration: none;
            border: 1px solid rgba(255,255,255,.2); border-radius: 0.25rem;
            padding: .35rem .8rem; background: transparent; cursor: pointer;
        }
        .tabbtn:hover { color: #fff; border-color: rgba(255,255,255,.5); }
        .qr-box { display: flex; justify-content: center; margin: 1rem 0; }
        .qr-box svg {
            background: #fff; padding: .6rem; border-radius: .25rem;
            width: 11rem; height: 11rem;
        }
        .mfa-secret {
            font-family: ui-monospace, monospace; font-size: .8rem;
            letter-spacing: .1rem; word-break: break-all; text-align: center;
            background: rgba(0,0,0,.4); border: 1px solid rgba(255,255,255,.15);
            border-radius: .25rem; padding: .5rem .6rem;
        }
        .modal-mask {
            display: none; position: fixed; inset: 0; z-index: 50;
            background: rgba(0,0,0,.6); backdrop-filter: blur(4px);
            align-items: center; justify-content: center; padding: 1rem;
        }
        .modal-mask.open { display: flex; }
        .modal-card { width: 22rem; }
    </style>
</head>
<body>
<div class="card shadow-lg">
    <div class="card-header">
        <h1 class="h5 mb-0">Manage MFA</h1>
        <div class="portal-tabs">
            <a class="tabbtn" href="index.php">Back to portal</a>
        </div>
    </div>
    <div class="card-body">
        <?php if ($error): ?>
            <div class="alert alert-danger mb-3">
                <?php echo htmlspecialchars($error, ENT_QUOTES, 'UTF-8'); ?>
            </div>
        <?php endif; ?>

        <?php if ($message): ?>
            <div class="alert alert-warning mb-3">
                <?php echo htmlspecialchars($message, ENT_QUOTES, 'UTF-8'); ?>
            </div>
        <?php endif; ?>

        <?php if (!$mfaOn): ?>
            <div class="alert alert-warning mb-3">
                <strong>MFA is not enabled for this credential.</strong>
                Ask the admin to enable it if you want a second factor.
            </div>
        <?php else: ?>
            <p class="mb-2" style="font-size:.85rem">
                Your current MFA setup — scan to add this credential on another
                OTP device:
            </p>
            <div class="qr-box" id="qrBox"></div>
            <p class="mfa-secret mb-2"><?php
                echo htmlspecialchars(trim(chunk_split($secret, 4, ' ')), ENT_QUOTES, 'UTF-8');
            ?></p>
            <div class="text-center mb-3">
                <button type="button" class="tabbtn" id="copySecret">Copy secret</button>
            </div>
            <div class="d-flex gap-2">
                <button type="button" class="btn btn-danger flex-grow-1" id="resetOpen">Reset MFA</button>
            </div>
        <?php endif; ?>
    </div>
</div>

<?php if ($mfaOn): ?>
<div class="modal-mask" id="resetModal">
    <div class="card modal-card shadow-lg">
        <div class="card-body">
            <div class="alert alert-warning mb-3">
                <strong>Reset MFA?</strong>
                Your existing MFA will stop working immediately. The new code
                must be set up in your OTP tool before you leave this session —
                otherwise you will not be able to sign in.
            </div>
            <form method="post">
                <input type="hidden" name="csrf_token"
                       value="<?php echo htmlspecialchars($_SESSION['csrf_token'], ENT_QUOTES, 'UTF-8'); ?>">
                <div class="d-flex gap-2">
                    <button type="submit" name="mfa_reset" value="1" class="btn btn-danger flex-grow-1">Reset</button>
                    <button type="button" class="btn btn-primary" id="resetCancel">Cancel</button>
                </div>
            </form>
        </div>
    </div>
</div>

<script src="assets/qrcode.js"></script>
<script>
(function(){
  qrcode.stringToBytes = qrcode.stringToBytesFuncs['UTF-8'];
  var qr = qrcode(0, 'M');
  qr.addData(<?= json_encode(gate_otpauth_uri($gateUser, $secret)) ?>);
  qr.make();
  document.getElementById('qrBox').innerHTML = qr.createSvgTag(5, 0);
  document.getElementById('copySecret').onclick = function(){
    var s = <?= json_encode($secret) ?>;
    var done = function(){ document.getElementById('copySecret').textContent = 'Copied'; };
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(s).then(done, done);
    } else {
      var t = document.createElement('textarea');
      t.value = s; document.body.appendChild(t); t.select();
      try { document.execCommand('copy'); } catch(e) {}
      t.remove(); done();
    }
  };
  var m = document.getElementById('resetModal');
  document.getElementById('resetOpen').onclick = function(){ m.classList.add('open'); };
  document.getElementById('resetCancel').onclick = function(){ m.classList.remove('open'); };
  m.addEventListener('click', function(e){ if (e.target === m) m.classList.remove('open'); });
})();
</script>
<?php endif; ?>
</body>
</html>
