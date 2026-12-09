<?php
require __DIR__ . '/lib.php';
require_login();

$map = forward_map();

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    csrf_check();
    if (isset($_POST['add'])) {
        $name   = trim($_POST['name'] ?? '');
        $listen = trim($_POST['listen'] ?? '');
        $target = trim($_POST['target'] ?? '');
        $tport  = trim($_POST['tport'] ?? '');
        if (!preg_match('/^[A-Za-z0-9](?:[A-Za-z0-9 ._-]{0,38}[A-Za-z0-9])?$/', $name)) {
            flash('service name: 1-40 chars — letters, digits, space, . _ -', false);
            header('Location: forwards.php'); exit;
        }
        if ($listen === '') {  // same suggestion the JS makes
            $s = (int)('5' . $tport);
            $listen = $s > 65535 ? (string)((int)$tport - 1) : (string)$s;
        }
        $listen = (string)(int)$listen;   // canonicalize: '056690' == '56690'
        $proto  = in_array($_POST['proto'] ?? 'tcp', ['tcp','udp','both'], true)
                  ? $_POST['proto'] : 'tcp';
        // The target reaches socat verbatim — same shape gate-admin.sh's
        // valid_host_or_ip requires (hostname, IPv4, or [v6]).
        if (!preg_match('/^[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?$/', $target)
            && !preg_match('/^\[[0-9A-Fa-f:]+\]$/', $target)
            && filter_var($target, FILTER_VALIDATE_IP) === false) {
            flash('target must be a hostname or IP', false);
            header('Location: forwards.php'); exit;
        }
        if (!ctype_digit($tport) || (int)$tport < 1 || (int)$tport > 65535) {
            flash('target port must be 1-65535', false);
            header('Location: forwards.php'); exit;
        }
        if (($dup = forward_conflict($map, $listen, $proto)) !== null) {
            flash("duplicate — port $listen already forwards "
                . ($dup['proto'] === 'both' ? 'TCP+UDP' : strtoupper($dup['proto']))
                . " to {$dup['target']}:{$dup['port']}; remove it first", false);
            header('Location: forwards.php'); exit;
        }
        $entry  = ($listen === $tport) ? "$target:$tport" : "$listen:$target:$tport";
        if ($proto !== 'tcp') $entry .= "/$proto";
        $raw    = conf_get('FORWARD_MAP');
        $new    = $raw === '' ? $entry : "$raw,$entry";
        $names  = forward_names_prune(forward_names(), $map);
        $names["$listen/$proto"] = $name;
        // conf-set respawns the listeners itself when FORWARD_MAP changes.
        [$rc, $out] = admin_run(['conf-set', "FORWARD_MAP=$new",
                                 'FORWARD_NAMES=' . forward_names_str($names)]);
        if ($rc === 0) conf_flush();
        flash_apply($out, $rc === 0);
        $map = forward_map();
    } elseif (isset($_POST['del'])) {
        $keep = array_filter($map, fn($f) => $f['raw'] !== $_POST['del']);
        $new  = implode(',', array_map(fn($f) => $f['raw'], $keep));
        [$rc, $out] = admin_run(['conf-set', "FORWARD_MAP=$new",
                                 'FORWARD_NAMES=' . forward_names_str(
                                     forward_names_prune(forward_names(), $keep))]);
        if ($rc === 0) conf_flush();
        flash_apply($out, $rc === 0);
        $map = forward_map();
    } elseif (isset($_POST['save_raw'])) {
        $new = preg_replace('/\s+/', '', trim($_POST['raw_map'] ?? ''));
        [$rc, $out] = admin_run(['conf-set', "FORWARD_MAP=$new"]);
        if ($rc === 0) {
            conf_flush();
            $map = forward_map();
            admin_run(['conf-set', 'FORWARD_NAMES=' . forward_names_str(
                forward_names_prune(forward_names(), $map))]);
            conf_flush();
        }
        flash_apply($out, $rc === 0);
        $map = forward_map();
    }
    header('Location: forwards.php'); exit;
}

page_head('Port forwards');
?>
<h1>Port forwards</h1>

<div class="card">
<h2>Active forwards</h2>
<?php if (!$map): ?><p class="hint">None configured.</p><?php else: ?>
<table>
<tr><th>service</th><th>proto</th><th>listen port</th><th>target</th><th>target port</th><th></th></tr>
<?php foreach ($map as $f): ?>
<tr>
  <td><?= $f['name'] !== null ? esc($f['name']) : '—' ?></td>
  <td><?= esc($f['proto']) ?></td>
  <td><?= esc($f['listen']) ?></td>
  <td><?= esc($f['target']) ?></td>
  <td><?= esc($f['port']) ?></td>
  <td><form method="post" data-apply style="display:inline"><?= csrf_field() ?>
    <button class="danger" name="del" value="<?= esc($f['raw']) ?>">remove</button>
  </form></td>
</tr>
<?php endforeach; ?>
</table>
<?php endif; ?>
</div>

<div class="card">
<h2>Add forward</h2>
<form method="post" data-apply>
<?= csrf_field() ?>
<div style="display:grid;grid-template-columns:1fr 1fr 1fr;gap:.75rem">
<div><?php label('Service name','A label for what this forward exposes — shown in the table and used to name the router rule on Firewall & Docker. Letters, digits, space, . _ -; 40 chars max.') ?>
<input type="text" name="name" maxlength="40" placeholder="NAS Drive" required></div>
<div><?php label('Target host / IP','Where the service actually lives: a LAN IP, hostname, or a sibling container name.') ?>
<input type="text" id="target" name="target" placeholder="192.168.1.1" required></div>
<div><?php label('Target port (real)','The port the service listens on at that address.') ?>
<input type="number" id="tport" name="tport" min="1" max="65535" required></div>
<div><?php label('Listen port (external)','The port GateD listens on and the router forwards to. A 5-prefixed value is suggested automatically: easy to remember and off the ports scanners probe. 54321 is reserved for the admin UI; gate ports warn.') ?>
<input type="number" id="listen" name="listen" min="1" max="65535" required disabled
  placeholder="auto: 5 + port"></div>
<div><?php label('Protocol','TCP covers most services. Pick UDP for things like WireGuard, DNS, game servers or QUIC. TCP+UDP runs both on the same port.') ?>
<select name="proto">
<option value="tcp">TCP</option>
<option value="udp">UDP</option>
<option value="both">TCP + UDP</option>
</select></div>
</div>
<p class="hint"><strong>Tip:</strong> the convention is a <code>5</code> in
front of the real port: NAS Drive <code>6690</code> → <code>56690</code>,
Active Backup <code>5510</code> → <code>55510</code>. Easy to remember, off
the ports scanners probe, and clear of the ports GateD already uses. To
expose the port unchanged, set listen = target. <code>54321</code> is
reserved for this admin UI; GateD's own ports (Settings) warn.</p>
<div><button type="submit" name="add" value="1">Add forward</button></div>
</form>
</div>
<script>
(function(){
  var tgt = document.getElementById('target'),
      tp  = document.getElementById('tport'),
      lp  = document.getElementById('listen'),
      dirty = false;
  lp.addEventListener('input', function(){ dirty = true; });
  function suggest(){
    var p = parseInt(tp.value, 10);
    if (!tgt.value || !p || p < 1) return;
    var s = parseInt('5' + p, 10);
    if (s > 65535) s = p - 1;      // e.g. 565535 -> use target-1 instead
    if (s < 1) s = p;
    lp.disabled = false;
    if (!dirty) lp.value = s;
    lp.placeholder = 'suggested: ' + s;
  }
  tgt.addEventListener('input', suggest);
  tp.addEventListener('input', suggest);
})();
</script>

<div class="card">
<h2>Advanced » raw FORWARD_MAP</h2>
<p class="hint">The same forwards as a comma-separated list:
<code>ip:port</code> or <code>listen:ip:port</code> per entry, with
<code>/udp</code> or <code>/both</code> appended for non-TCP. Saved
verbatim after validation — service names whose entry disappears are
dropped.</p>
<form method="post" data-apply>
<?= csrf_field() ?>
<textarea name="raw_map" rows="3"><?= esc(conf_get('FORWARD_MAP')) ?></textarea>
<div style="margin-top:.6rem"><button type="submit" name="save_raw" value="1">Save raw map</button></div>
</form>
</div>

<div class="card">
<p class="hint">Each new listen port also needs a compose
<code>ports:</code> line and a router port-forward. The
<a href="deploy.php" style="color:#fdba74">Firewall &amp; Docker</a> page
generates both, ready to paste.</p>
</div>
<?php page_foot(); ?>
