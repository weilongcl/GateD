<?php
require __DIR__ . '/lib.php';
require_login();

// ---- whitelist add/remove ----------------------------------------------------
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    csrf_check();
    if (isset($_POST['wl_add'])) {
        $ip   = trim($_POST['wl_ip'] ?? '');
        $durN = trim($_POST['wl_dur_n'] ?? '');
        $durU = $_POST['wl_dur_u'] ?? '';
        $perm = !empty($_POST['wl_perm']);
        $note = substr(preg_replace('/[^\x20-\x7E]/', '', trim($_POST['wl_note'] ?? '')), 0, 80);
        if (!filter_var(preg_replace('|/.*$|', '', $ip), FILTER_VALIDATE_IP) && !preg_match('/^[0-9a-fA-F:.\/]+$/', $ip)) {
            flash('invalid IP or CIDR', false);
        } elseif (!$perm && ($durN === '' || !ctype_digit($durN) || (int)$durN < 1)) {
            flash('duration needs a whole number of units', false);
        } elseif (!$perm && !in_array($durU, ['minutes','hours','days','weeks','months'], true)) {
            flash('bad duration unit', false);
        } else {
            $dur = ((int)$durN) . ' ' . $durU;
            [$rc2, $out] = $perm
                ? admin_run(['wl-perm', $ip])
                : admin_run(['wl-add', $ip, $dur]);
            flash($out, $rc2 === 0);
            $status = $rc2 !== 0 ? 'failed: general'
                    : (str_contains($out, 'Already whitelisted') ? 'failed: duplicate'
                    : (str_contains($out, 'Replacing existing timed entry') ? 'success: replaced previous' : 'success'));
            audit_log($_SESSION['admin'] ?? 'admin',
                $perm ? 'add-permanent' : 'add-timed', $ip,
                trim(($perm ? 'no expiry' : $dur) . ($note !== '' ? " — $note" : '')),
                $_SERVER['REMOTE_ADDR'] ?? '', $status);
        }
    } elseif (isset($_POST['wl_del'])) {
        $delIp = trim($_POST['wl_del']);
        [$rc2, $out] = admin_run(['wl-del', $delIp]);
        flash($out, $rc2 === 0);
        $status = $rc2 !== 0 ? 'failed: general'
                : (str_contains($out, 'No rules found') ? 'failed: not found' : 'success');
        audit_log($_SESSION['admin'] ?? 'admin', 'remove', $delIp,
            $rc2 === 0 ? '' : $out, $_SERVER['REMOTE_ADDR'] ?? '', $status);
    }
    header('Location: whitelist.php'); exit;
}

// ---- current WHITELIST rules -------------------------------------------------
[$rcWl, $wlOut] = admin_run(['wl-list']);
// timed.list holds "IP|expiry_epoch" for replay; map IP -> expiry for display.
$timedMap = [];
$tf = CONFIG_DIR . '/state/timed.list';
if (is_readable($tf)) {
    foreach (file($tf, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) as $l) {
        [$tip, $te] = array_pad(explode('|', $l, 2), 2, '');
        if ($tip !== '') $timedMap[$tip] = $te;
    }
}
// The container's default gateway — whitelisting it unrestricted opens the
// gate to everything NAT'd through it (all clients on userland-proxy
// platforms). The legit docker-host rule is port-restricted and excluded.
$gateway = null;
foreach (@file('/proc/net/route') ?: [] as $rl) {
    $f = preg_split('/\s+/', trim($rl));
    if (count($f) > 2 && $f[1] === '00000000' && ctype_xdigit($f[2])) {
        $gateway = implode('.', array_map('hexdec', array_reverse(str_split($f[2], 2))));
        break;
    }
}
// Join each live rule to its most recent add in the audit log so the table
// shows who created it + their note instead of the raw iptables comment.
// IPs normalize to CIDR form in the log (/32, /128), matching iptables -S.
$history  = isset($_GET['history']);
$auditMeta = [];
$auditAll  = [];
$auditSeen = [];
$auditFiles = [];
if ($history) {
    // Merge rotated copies too — oldest first so the most recent add wins.
    // The live file is re-seeded with the rotated tail at every rotation,
    // so identical lines are deduped to avoid double-counting history.
    foreach (glob(LOGS_DIR . '/audit/whitelist-audit.log*') ?: [] as $f) {
        if (preg_match('/\.log(\.\d+)?(\.gz)?$/', $f)) $auditFiles[] = $f;
    }
    usort($auditFiles, function ($a, $b) {
        $age = fn($f) => preg_match('/\.(\d+)(\.gz)?$/', $f, $m) ? -(int)$m[1] : 0;
        return $age($a) <=> $age($b);   // .14.gz … .2.gz, .1, live (newest)
    });
} else {
    $auditFiles = [LOGS_DIR . '/audit/whitelist-audit.log'];
}
foreach ($auditFiles as $f) {
    if (!is_readable($f)) continue;
    // compress.zlib://: gzfile() takes no flag arg — its lines would keep
    // their \n and silently defeat the dedupe below.
    $lines = file(
        (str_ends_with($f, '.gz') ? 'compress.zlib://' : '') . $f,
        FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES
    ) ?: [];
    foreach ($lines as $l) {
        if (isset($auditSeen[$l])) continue;
        $auditSeen[$l] = true;
        $auditAll[] = $l;
        $p = explode(' | ', $l, 7);
        if (count($p) < 7) continue;
        if (!str_starts_with($p[2], 'add')) continue;   // adds only — the rule's creator
        $auditMeta[$p[3]] = ['actor' => $p[1], 'detail' => $p[6]];
    }
}
$wlRows = [];
$gatewayWhitelisted = false;
foreach (explode("\n", $wlOut) as $line) {
    if (!preg_match('/^-A\s+WHITELIST\s+-s\s+(\S+)(.*)$/', $line, $m)) continue;
    $src = $m[1]; $rest = $m[2];
    $comment = '';
    // iptables -S quotes comments only when they contain special chars —
    // "docker-host" prints bare, so accept both quoted and unquoted forms.
    if (preg_match('/--comment\s+"?([^"\s]+)"?/', $rest, $cm)) $comment = $cm[1];
    if ($gateway !== null && $src === "$gateway/32" && !str_contains($rest, '--dports')) {
        $gatewayWhitelisted = true;
    }
    $expiry = '—';
    $removable = false;
    if (str_starts_with($comment, 'permanent-whitelist-')) {
        $type = 'permanent'; $removable = true;
    } elseif (str_starts_with($comment, 'whitelist-')) {
        $type = 'timed'; $removable = true;
        if (isset($timedMap[$src])) {
            $left = (int)$timedMap[$src] - time();
            $expiry = date('Y-m-d H:i', (int)$timedMap[$src])
                    . ($left > 0 ? ' (in ' . round($left/3600, 1) . 'h)' : ' (expired)');
        }
    } else {
        $type = $comment !== '' ? "system ($comment)" : 'static (conf)';
    }
    $wlRows[] = ['src' => $src, 'type' => $type, 'expiry' => $expiry,
                 'comment' => $comment, 'rm' => $removable,
                 'actor' => $auditMeta[$src]['actor'] ?? '',
                 'detail' => $auditMeta[$src]['detail'] ?? ''];
}

page_head('Whitelist');
?>
<h1>Whitelist</h1>

<?php if ($gatewayWhitelisted): ?>
<div class="warn"><strong>The docker gateway (<?= esc($gateway) ?>) is whitelisted.</strong>
On macOS/Windows Docker Desktop, every visitor appears to come from that
address, so this opens GateD to everyone. Remove it unless intended;
on Linux it only covers traffic from the host itself.</div>
<?php endif; ?>

<div class="card">
<h2>Current entries</h2>
<?php if (!$wlRows): ?><p class="hint">No whitelist rules.</p><?php else: ?>
<table>
<tr><th>source</th><th>type</th><th>expires</th><th>actor</th><th>detail</th><th></th></tr>
<?php foreach ($wlRows as $r): ?>
<tr>
  <td><code><?= esc($r['src']) ?></code></td>
  <td><?= esc($r['type']) ?></td>
  <td><?= esc($r['expiry']) ?></td>
  <td><code><?= esc($r['actor'] !== '' ? $r['actor'] : '—') ?></code></td>
  <td><?= esc($r['detail'] !== '' ? $r['detail'] : '—') ?></td>
  <td><?php if ($r['rm']): ?>
    <form method="post" data-apply style="display:inline"><?= csrf_field() ?>
      <button class="danger" name="wl_del" value="<?= esc($r['src']) ?>">remove</button>
    </form><?php endif; ?>
  </td>
</tr>
<?php endforeach; ?>
</table>
<?php endif; ?>
<h3 style="font-size:.95rem;margin-top:1rem">Add an entry</h3>
<form method="post" data-apply>
<?= csrf_field() ?>
<div style="display:grid;grid-template-columns:2fr 1.4fr 1fr auto;gap:.75rem;align-items:end">
<div><?php label('IP or CIDR','The address to let in: a single IP like 203.0.113.7 or a range like 198.51.100.0/24. IPv6 needs IPv6 lockdown enabled in Settings.') ?>
<input type="text" name="wl_ip" placeholder="203.0.113.7" required></div>
<div><?php label('Duration','How long the rule stays before auto-expiring. Disabled when permanent is checked.') ?>
<div style="display:flex;gap:.4rem">
<input type="number" name="wl_dur_n" id="wlDurN" min="1" value="12" style="width:5rem">
<select name="wl_dur_u" id="wlDurU">
<option value="minutes">minutes</option>
<option value="hours" selected>hours</option>
<option value="days">days</option>
<option value="weeks">weeks</option>
<option value="months">months</option>
</select></div></div>
<div><?php label('Permanent','No expiry; saved to permanent.list and re-applied at every boot.') ?>
<label style="display:block;margin:.4rem 0"><input type="checkbox" name="wl_perm" id="wlPerm" value="1"> permanent</label></div>
<div><button type="submit" name="wl_add" value="1">Add</button></div>
</div>
<div style="margin-top:.5rem"><?php label('Comment (optional)','A note recorded in the activity log below, e.g. who or what this entry is for.') ?>
<input type="text" name="wl_note" maxlength="80"></div>
<script>
document.getElementById('wlPerm').addEventListener('change', function(){
  var off = this.checked;
  ['wlDurN','wlDurU'].forEach(function(id){
    var el = document.getElementById(id);
    el.disabled = off;
    el.style.opacity = off ? '.45' : '';
  });
});
</script>
</form>
</div>

<div class="card">
<h2>Recent activity</h2>
<p class="hint">Every add, remove, and expiry — from this page, the Access
Portal, and the API (actor <code>api-key</code>). Timed-out entries log
as actor <code>system</code>. The full log lives in
<code>/config/logs/audit/whitelist-audit.log</code>.<?= $history
    ? ' Showing the last 50 entries merged from live + rotated logs.' : '' ?></p>
<?php
$auditLines = $history
    ? array_slice($auditAll, -50)
    : array_slice(@file(LOGS_DIR . '/audit/whitelist-audit.log', FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: [], -12);
if (!$auditLines): ?><p class="hint">(no recorded activity)</p><?php else: ?>
<table><tr><th>when</th><th>actor</th><th>action</th><th>ip</th><th>actor ip</th><th>status</th><th>detail</th></tr>
<?php foreach (array_reverse($auditLines) as $l):
    // 7 = ts|actor|action|ip|from|status|detail; 6 = no status; 5 = no from.
    $parts = explode(' | ', $l, 7);
    if (count($parts) === 5) {
        [$ts, $actor, $action, $aip, $detail] = $parts; $from = $status = '';
    } elseif (count($parts) === 6) {
        [$ts, $actor, $action, $aip, $from, $detail] = $parts; $status = '';
    } else {
        [$ts, $actor, $action, $aip, $from, $status, $detail] = array_pad($parts, 7, '');
    } ?>
<tr><td><?= esc(date('Y-m-d H:i', strtotime($ts) ?: 0)) ?></td><td><?= esc($actor) ?></td>
<td><?= esc($action) ?></td><td><code><?= esc($aip) ?></code></td>
<td><code><?= esc($from !== '' && $from !== '-' ? $from : '—') ?></code></td>
<td><?= esc($status !== '' ? $status : '—') ?></td><td><?= esc($detail) ?></td></tr>
<?php endforeach; ?>
</table>
<?php endif; ?>
</div>

<div class="card">
<h2>Historical records</h2>
<?php if (!$history): ?>
<p class="hint">If details are missing, they were rotated out of the live
log. Click to pull the historical records in as well.</p>
<p><a class="btn secondary" href="whitelist.php?history=1">Show historical actor &amp; details</a></p>
<?php else: ?>
<p class="hint">Actor/detail columns merged across the live audit log and its
rotated copies (<code>/config/logs/audit/whitelist-audit.log*</code>), deduplicated.
<a href="whitelist.php">Back to current tail</a></p>
<?php endif; ?>
</div>
<?php page_foot(); ?>
