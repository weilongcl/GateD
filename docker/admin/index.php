<?php
require __DIR__ . '/lib.php';
require_login();
page_head('Dashboard');

[$rc, $statusOut] = admin_run(['status']);
$status = [];
foreach (explode("\n", $statusOut) as $line) {
    if (strpos($line, '=') !== false) {
        [$k, $v] = explode('=', $line, 2);
        $status[$k] = $v;
    }
}
$forwards = forward_map();
$vhosts   = glob(VHOSTS_DIR . '/*.conf') ?: [];

?>
<h1>Dashboard</h1>
<?php if (file_exists(CONFIG_DIR . '/state/.restart-requested')): ?>
<div class="flash ok">Last UI-requested restart:
<?= esc(trim(file_get_contents(CONFIG_DIR . '/state/.restart-requested'))) ?></div>
<?php endif; ?>

<div class="card">
<h2>Container</h2>
<table>
<tr><th>image build</th><td><?= esc($status['image_build'] ?? '?') ?></td></tr>
<tr><th>debian</th><td><?= esc($status['debian'] ?? '?') ?></td></tr>
<tr><th>apache</th><td><?= esc($status['apache'] ?? '?') ?></td></tr>
<tr><th>certbot</th><td><?= esc($status['certbot'] ?? '?') ?></td></tr>
<tr><th>uptime</th><td><?= esc($status['uptime'] ?? '?') ?></td></tr>
</table>
</div>

<div class="card">
<h2>GateD state</h2>
<table>
<tr><th>whitelist rules (v4)</th><td><?= esc($status['rules_v4'] ?? '?') ?></td></tr>
<tr><th>timed entries</th><td><?= esc($status['timed_entries'] ?? '0') ?></td></tr>
<tr><th>permanent entries</th><td><?= esc($status['permanent_entries'] ?? '0') ?></td></tr>
<tr><th>port forwards configured</th><td><?= count($forwards) ?></td></tr>
<tr><th>custom vhosts</th><td><?= count($vhosts) ?></td></tr>
<tr><th>gate hostname</th><td><?= esc(conf_get('GATE_HOSTNAME', '(unset)')) ?></td></tr>
<tr><th>IPv6 lockdown</th><td><?= esc(conf_get('IPV6_ENABLED', 'no')) ?></td></tr>
</table>
</div>

<div class="card">
<h2>Reminder</h2>
<p class="hint">Two things worth remembering: this page uses a self-signed
cert, so the browser warning is normal. It is intended for LAN use only;
never port-forward 54321. Software updates need a rebuild rather than a
restart; run <code>docker/reimage.sh</code> on the host
(see <a href="system.php" style="color:#93c5fd">System</a>).</p>
</div>
<?php page_foot(); ?>
