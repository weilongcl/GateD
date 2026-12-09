<?php
require __DIR__ . '/lib.php';
require_login();

$map = forward_map();
// Host-side publish ports for GateD itself — docker maps them into
// the container's internal listeners (fixed 580/5443).
$ext443 = conf_get('GATE_HTTPS_PORT', '5443');
$ext80  = conf_get('GATE_HTTP_PORT', '580');
// Container-internal listeners — fixed by the image (580/5443), NOT the
// publish ports. Publish ports only change the LEFT side of these lines.
$int443 = conf_get('GATE_HTTPS_LISTEN', '5443');
$int80  = conf_get('GATE_HTTP_LISTEN', '580');

$compose = "services:\n  gate:\n    restart: unless-stopped\n    cap_add:\n      - NET_ADMIN\n"
    . "    logging:   # cap docker's own json-file logs (stdout/stderr)\n"
    . "      driver: json-file\n      options:\n"
    . "        max-size: \"10m\"\n        max-file: \"3\"\n    ports:\n"
    . "      - \"$ext443:$int443\"   # portal + vhosts\n      - \"$ext80:$int80\"   # Let's Encrypt HTTP-01 and https redirect\n"
    . "      - \"54321:54321\"   # admin UI — LAN only, never router-forward it\n";
foreach ($map as $f) {
    $c = '   # port forward: ' . ($f['name'] ?? '—');
    if ($f['proto'] !== 'udp') $compose .= "      - \"{$f['listen']}:{$f['listen']}\"$c\n";
    if ($f['proto'] !== 'tcp') $compose .= "      - \"{$f['listen']}:{$f['listen']}/udp\"$c\n";
}

$hostIp = detect_host_ip();
$H = $hostIp !== '' ? $hostIp : '<this host>';

// One row per router rule, in the column order common router UIs use.
// The internal port is the HOST port — the final hop to the app server
// is GateD's own forward config, not the router's business.
$natRows = [
    ['Portal + vhosts',        'TCP', '443', $ext443],
    ["HTTPS redirect + Let's Encrypt", 'TCP', '80',  $ext80],
];
foreach ($map as $f) {
    foreach (($f['proto'] === 'both' ? ['tcp', 'udp'] : [$f['proto']]) as $pp)
        $natRows[] = ['Port forward: ' . ($f['name'] ?? '—'),
                      strtoupper($pp), $f['port'], $f['listen']];
}

page_head('Firewall & Docker');
?>
<h1>Firewall &amp; Docker</h1>

<div class="card">
<h2>docker-compose <code>ports:</code> block</h2>
<p class="hint">Paste these lines into the <code>ports:</code> section of
the Docker config that runs the GateD container itself —
<code>docker-compose.yml</code> for a CLI deploy, or the stack
definition in Portainer. Docker only opens the ports listed. Added a
new listen port? Add its line to the same file and run
<code>docker compose up -d</code> again — Docker recreates the
container because the config changed (a plain restart will not pick
it up). Keep the admin port private by binding it to the LAN IP only,
e.g. <code>"192.168.x.x:54321:54321"</code>.</p>
<pre><?= esc($compose) ?></pre>
</div>

<div class="card">
<h2>Router / firewall NAT rules</h2>
<?php if ($hostIp): ?>
<p class="hint">Detected this host's LAN IP as
<strong><?= esc($hostIp) ?></strong> (from the address used to open this
page); filled in below.</p>
<?php else: ?>
<div class="warn">This host's LAN IP could not be detected because this page
was opened by name or localhost. Reopen it as
<code>https://&lt;host LAN IP&gt;:54321</code> and it fills in automatically;
until then <code>&lt;this host&gt;</code> is a placeholder.</div>
<?php endif; ?>
<p class="hint">Every rule must point at <strong>this host</strong>.
Forwarding straight to the app server leaves a direct WAN→app path open
that bypasses GateD. The Port column assumes the canonical service port
(what clients dial); pick any WAN port you like — only the Target
IP and Target port are fixed. Never forward <code>54321</code> — the admin
UI stays inside the LAN. Also check that UPnP/NAT-PMP is off on the
router.</p>
<table>
<tr><th>Service</th><th>Protocol</th><th>Port</th><th>Target IP</th><th>Target port</th></tr>
<?php foreach ($natRows as [$svc, $proto, $wan, $lan]): ?>
<tr><td><?= esc($svc) ?></td><td><?= esc($proto) ?></td>
<td><code><?= esc($wan) ?></code></td><td><code><?= esc($H) ?></code></td>
<td><code><?= esc($lan) ?></code></td></tr>
<?php endforeach; ?>
</table>
</div>

<div class="card">
<h2>Downstream vhost generator</h2>
<p class="hint">Generates a ready-to-adapt Apache vhost for the
<strong>app server behind</strong> one of the saved vhosts: the right listen
port, a TLS skeleton, and the <code>mod_remoteip</code> setup so the app
sees real visitor IPs via <code>X-Forwarded-For</code> rather than the
gate's.</p>
<p class="warn"><strong>This is a starting-point guide rather than a finished
config.</strong> It covers the common single-site case; anything beyond that
(authentication, custom directives, SSL on the app server, app-specific
rewrites) must be configured by hand on that server.</p>
<?php
$vhList   = vhost_list();
$selVh    = $_POST['ds_vhost'] ?? '';
$gateIp   = trim($_POST['ds_ip'] ?? $hostIp);
$snippet  = '';
$selInfo  = null;
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['ds_gen'])) {
    csrf_check();
    foreach ($vhList as $v) if ($v['name'] === $selVh) $selInfo = $v;
    if (!$selInfo) {
        flash('pick a saved vhost', false);
    } elseif (!filter_var($gateIp, FILTER_VALIDATE_IP)) {
        flash('gate IP looks invalid — needed for the trusted-proxy line', false);
    } else {
        $h = $selInfo['hostname'];
        $be   = parse_url($selInfo['backend']) ?: [];
        $bssl = ($be['scheme'] ?? 'http') === 'https';
        $bport = $be['port'] ?? ($bssl ? 443 : 80);
        $ssl = $bssl
            ? "    SSLEngine on\n"
            . "    SSLCertificateFile /path/to/cert.pem      # <- fill in\n"
            . "    SSLCertificateKeyFile /path/to/key.pem    # <- fill in\n\n"
            : '';
        $snippet = "# Downstream vhost — deploy on the server behind {$selInfo['backend']}\n"
                 . "# (needs mod_remoteip: 'a2enmod remoteip' on Debian/Ubuntu)\n\n"
                 . "<VirtualHost *:$bport>\n"
                 . "    ServerName $h\n"
                 . $ssl
                 . "    DocumentRoot /var/www/html   # <- point at your app\n\n"
                 . "    # GateD resolves the CDN's real-client-IP header itself, so\n"
                 . "    # X-Forwarded-For arriving here already carries the visitor's IP.\n"
                 . "    # Trust it only from GateD — anything that can reach this\n"
                 . "    # server directly could spoof the header.\n"
                 . "    RemoteIPHeader X-Forwarded-For\n"
                 . "    RemoteIPTrustedProxy $gateIp\n\n"
                 . "    # %a in logs now shows the real client IP.\n"
                 . "    ErrorLog \${APACHE_LOG_DIR}/{$selInfo['name']}-error.log\n"
                 . "    CustomLog \${APACHE_LOG_DIR}/{$selInfo['name']}-access.log combined\n"
                 . "</VirtualHost>\n";
    }
}
?>
<?php if (!$vhList): ?>
<p class="hint">No saved proxy vhosts yet. Create one on the
<a href="vhosts.php" style="color:#93c5fd">HTTP vhosts</a> page first.</p>
<?php else: ?>
<form method="post">
<?= csrf_field() ?>
<div style="display:grid;grid-template-columns:1fr 1fr;gap:.75rem">
<div><?php label('Proxy vhost', 'Which saved vhost to generate for. The listen port and TLS section in the output come from its backend URL.') ?>
<select name="ds_vhost">
<?php foreach ($vhList as $v): ?>
<option value="<?= esc($v['name']) ?>" <?= $selVh===$v['name']?'selected':'' ?>>
<?= esc("{$v['hostname']} → {$v['backend']}") ?></option>
<?php endforeach; ?>
</select></div>
<div><?php label('GateD IP (as seen by backend)', 'The IP the app server will see proxied traffic coming from, usually this host\'s LAN IP. It becomes the trusted proxy in the generated config.') ?>
<input type="text" name="ds_ip" value="<?= esc($gateIp) ?>" placeholder="192.168.1.5" required></div>
</div>
<div style="margin-top:.6rem"><button type="submit" name="ds_gen" value="1" class="secondary">Generate downstream vhost</button></div>
</form>
<?php if ($snippet): ?><pre style="margin-top:.8rem"><?= esc($snippet) ?></pre><?php endif; ?>
<?php endif; ?>
</div>

<div class="card">
<h2>Requirements checklist</h2>
<p class="warn"><strong>Check these before anything else; without them the
gate cannot work.</strong> GateD decides who to let in by the visitor's
real IP, which only survives if traffic reaches the container un-NAT'd.
Docker Desktop on macOS/Windows, rootless Docker, or a VM with
hypervisor-level NAT hides it behind a proxy address, and then nothing
forwards correctly. A Linux host, or a Linux VM with bridged/routed
networking, is required.</p>
<table>
<tr><th>cap_add NET_ADMIN</th><td>lets the container manage its own
firewall rules</td></tr>
<tr><th>restart: unless-stopped</th><td>makes the restart button on the
System page work</td></tr>
<tr><th>./config → /config mount</th><td>where settings, certs and logs are
kept</td></tr>
<tr><th>host platform</th><td>a Linux host or Linux VM with bridged
networking. Docker Desktop (macOS/Windows) works for trying the UI but
cannot forward real traffic</td></tr>
</table>
</div>
<?php page_foot(); ?>
