<?php
require __DIR__ . '/lib.php';
require_login();

$vhosts = glob(VHOSTS_DIR . '/*.conf') ?: [];
// Container-internal gate listeners — the publish ports seen outside are
// a docker-compose concern; Apache inside always binds these.
$lh = conf_get('GATE_HTTP_LISTEN', '580');
$ls = conf_get('GATE_HTTPS_LISTEN', '5443');
$gh = strtolower(conf_get('GATE_HOSTNAME'));   // portal FQDN — vhosts may not claim it

function stage_and_save(string $name, string $content): array {
    file_put_contents(STAGE_DIR . "/$name.conf", $content);
    return admin_run(['vhost-save', $name]);
}

// Which enabled vhost file claims $host as a ServerName/ServerAlias
// (basename w/o .conf), excluding $exclude — or '' when unclaimed.
function servername_taken_by(string $host, string $exclude = ''): string {
    foreach (vhost_list() as $v) {
        if ($v['name'] === $exclude) continue;
        if (in_array($host, $v['names'], true)) return $v['name'];
    }
    return '';
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    csrf_check();
    if (isset($_POST['save_basic'])) {
        $host    = strtolower(trim($_POST['hostname'] ?? ''));
        $name    = preg_replace('/[^a-z0-9]+/', '-', $host);  // dots become dashes for the filename
        $backend = trim($_POST['backend'] ?? '');
        $p80     = !empty($_POST['port80']);
        $p443    = true; // HTTPS is mandatory for form-generated vhosts
        $ws      = !empty($_POST['ws']);
        $nossl   = !empty($_POST['no_ssl_check']);
        $auth    = !empty($_POST['portal_auth']);
        $noindex = !empty($_POST['noindex']);
        $lin     = cert_lineage_for($host);
        // No issued cert yet — HTTPS still works off the self-signed fallback;
        // the certbot deploy hook repoints this vhost once a cert covers $host.
        $certf   = $lin !== '' ? CONFIG_DIR . "/letsencrypt/live/$lin/fullchain.pem" : CONFIG_DIR . '/certs/admin.crt';
        $keyf    = $lin !== '' ? CONFIG_DIR . "/letsencrypt/live/$lin/privkey.pem"  : CONFIG_DIR . '/certs/admin.key';
        if (!preg_match('/^[a-z0-9.-]+$/', $name) || !preg_match('/^[a-z0-9.-]+$/', $host)) {
            flash('vhost name and FQDN must be DNS-safe', false);
        } elseif ($gh !== '' && $host === $gh) {
            flash("$host is the Access Portal's own FQDN — a proxy vhost can't claim it", false);
        } elseif (!preg_match('#^https?://[A-Za-z0-9._:\[\]-]+(:\d+)?$#', $backend)) {
            flash('backend must look like https://host:port', false);
        } elseif (!$p80 && !$p443) {
            flash('pick at least one listen port', false);
        } else {
            $extra = '';
            if ($ws) {
                $wsbe = (str_starts_with($backend, 'https://') ? 'wss://' : 'ws://')
                    . preg_replace('#^https?://#', '', $backend);
                $extra .= "    # WebSocket upgrade passthrough\n"
                    . "    RewriteEngine on\n"
                    . "    RewriteCond %{HTTP:Upgrade} websocket [NC]\n"
                    . "    RewriteCond %{HTTP:Connection} upgrade [NC]\n"
                    . "    RewriteRule ^/?(.*) \"{$wsbe}/\$1\" [P,L]\n";
            }
            if ($nossl) {
                $extra .= "    # Downstream presents self-signed or mismatched TLS\n"
                    . "    SSLProxyEngine on\n"
                    . "    SSLProxyVerify none\n"
                    . "    SSLProxyCheckPeerCN off\n"
                    . "    SSLProxyCheckPeerName off\n"
                    . "    SSLProxyCheckPeerExpire off\n";
            }
            if ($auth) {
                // Same user file the Access Portal verifies against —
                // Apache answers failures itself and logs them to this
                // vhost's own ErrorLog.
                $extra .= "    # Sign-in required (Access Portal users)\n"
                    . "    <Location \"/\">\n"
                    . "        AuthType Basic\n"
                    . "        AuthName \"Restricted Area\"\n"
                    . "        AuthUserFile /etc/apache2/.htpasswd-gate\n"
                    . "        Require valid-user\n"
                    . "    </Location>\n";
            }
            if ($noindex) {
                // Backend doesn't send it itself — stamp the header on
                // every response, errors included ('always' table).
                $extra .= "    # Ask crawlers not to index this service\n"
                    . "    Header always set X-Robots-Tag \"noindex, nofollow\"\n";
            }
            $tpl = file_get_contents('/usr/share/gated/proxy.vhost.conf');
            $render = fn(string $vh) => str_replace(
                ['@PROXY_HOSTNAME@', '@BACKEND_URL@', '@VHOST_NAME@', '@EXTRA_BLOCK@',
                 '@LISTEN_HTTP_PORT@', '@LISTEN_HTTPS_PORT@', '${APACHE_LOG_DIR}'],
                [$host, $backend, $name, $extra, $lh, $ls, LOGS_DIR],
                $vh
            );
            $content = '';
            if ($p80) {
                // Plain-HTTP vhosts are only ever generated as redirects —
                // unencrypted proxying isn't offered in the basic form
                // (the raw editor remains available for that).
                $content .= "<VirtualHost *:$lh>\n"
                    . "    ServerName $host\n"
                    . "    ServerAdmin webmaster@localhost\n"
                    . "    Redirect permanent / https://$host/\n"
                    . "    ErrorLog " . LOGS_DIR . "/$name-error.log\n"
                    . "    CustomLog " . LOGS_DIR . "/$name-access.log combined\n"
                    . "</VirtualHost>\n";
            }
            if ($p443) {
                // Only the template's second (proxy) block renders here — its
                // first block is the cleartext redirect, which the form emits
                // itself under :$lh. Rendering both on the HTTPS port gave a
                // duplicate ServerName whose self-Redirect shadowed the proxy.
                $vh443 = substr($tpl, strpos($tpl, '</VirtualHost>') + strlen('</VirtualHost>'));
                $vh443 = str_replace(
                    ['/config/certs/admin.crt', '/config/certs/admin.key'],
                    [$certf, $keyf],
                    $vh443
                );
                $content .= "\n" . $render($vh443);
            }
            // filenames must sort after 000-gate.conf — GateD is the
            // catch-all default vhost, so nothing may precede it in sites-enabled
            $file = preg_match('/^[a-z]/', $name) ? $name : "n-$name";
            if (file_exists(VHOSTS_DIR . "/$file.conf")
                || ($tb = servername_taken_by($host, $file)) !== '') {
                flash("duplicate — a vhost already claims $host"
                    . ($tb !== '' ? " ($tb.conf)" : " ($file.conf)")
                    . "; edit or remove it first", false);
                $vhosts = glob(VHOSTS_DIR . '/*.conf') ?: [];
                header('Location: vhosts.php'); exit;
            }
            [$rc, $out] = stage_and_save($file, $content);
            flash_apply($out, $rc === 0);
            if ($rc === 0 && $p443 && $lin === '') {
                flash("note: no cert covers $host yet — HTTPS serves the fallback "
                    . "self-signed cert and auto-upgrades once certbot issues a covering one", true);
            }
        }
        $vhosts = glob(VHOSTS_DIR . '/*.conf') ?: [];
    } elseif (isset($_POST['save_raw'])) {
        $name = strtolower(trim($_POST['name_raw'] ?? ''));
        $content = $_POST['content'] ?? '';
        // Every claimed name — all ServerName AND ServerAlias tokens across
        // all <VirtualHost> blocks — is checked: an alias smuggles a claimed
        // FQDN past a first-line-only match.
        $names = [];
        if (preg_match_all('/^\s*Server(?:Name|Alias)\s+(.+)/mi', $content, $nm)) {
            foreach ($nm[1] as $line) {
                foreach (preg_split('/\s+/', trim($line)) as $t) {
                    if ($t !== '') $names[] = strtolower($t);
                }
            }
        }
        $names = array_unique($names);
        if (!preg_match('/^[a-z0-9.-]+$/', $name)) {
            flash('bad vhost name', false);
        } elseif (!str_contains($content, '<VirtualHost')) {
            flash('content does not look like a vhost (missing <VirtualHost>)', false);
        } else {
            $file  = preg_match('/^[a-z]/', $name) ? $name : "n-$name";
            $tb    = '';
            $ghHit = '';
            foreach ($names as $n) {
                if ($gh !== '' && $n === $gh) { $ghHit = $n; break; }
                if (($tb = servername_taken_by($n, $file)) !== '') break;
            }
            if ($ghHit !== '') {
                flash("vhost ServerName/Alias $ghHit is the Access Portal's own FQDN", false);
            } elseif ($tb !== '') {
                flash("duplicate — $tb.conf already claims $n", false);
            } elseif (file_exists(VHOSTS_DIR . "/$file.conf")
                      && ($_POST['editing'] ?? '') !== $file) {
                // Overwriting an existing file is only allowed through its
                // own edit link; a fresh save under a taken name is refused.
                flash("duplicate — $file.conf already exists; use its edit link or remove it", false);
            } else {
                [$rc, $out] = stage_and_save($file, $content);
                flash_apply($out, $rc === 0);
            }
        }
        $vhosts = glob(VHOSTS_DIR . '/*.conf') ?: [];
    } elseif (isset($_POST['del'])) {
        [$rc, $out] = admin_run(['vhost-del', $_POST['del']]);
        flash($out, $rc === 0);
        $vhosts = glob(VHOSTS_DIR . '/*.conf') ?: [];
    }
    header('Location: vhosts.php'); exit;
}

$editing = $_GET['edit'] ?? '';
$editContent = $editing && preg_match('/^[a-z0-9.-]+$/', $editing)
    ? (string)@file_get_contents(VHOSTS_DIR . "/$editing.conf") : '';

page_head('HTTP/S vhosts');
?>
<h1>HTTP/S vhosts</h1>

<div class="card">
<h2>Enabled vhosts</h2>
<?php $infos = vhost_list(); ?>
<?php if (!$infos): ?><p class="hint">None yet.</p><?php else: ?>
<table><tr><th>FQDN</th><th>Backend URL</th><th>Listen ports</th><th>Sign-in</th><th></th></tr>
<?php foreach ($infos as $v): ?>
<tr>
  <td><?= esc($v['hostname'] ?: $v['name']) ?></td>
  <td><?= esc($v['backend'] ?: '—') ?></td>
  <td><?= esc(implode(' ', array_map(fn($p) => ":$p", $v['ports']))) ?></td>
  <td><?= $v['auth'] ? 'required' : '—' ?></td>
  <td>
    <a class="btn secondary" href="vhosts.php?edit=<?= esc($v['name']) ?>">edit</a>
    <form method="post" data-apply style="display:inline"><?= csrf_field() ?>
      <button class="danger" name="del" value="<?= esc($v['name']) ?>">remove</button>
    </form>
  </td>
</tr>
<?php endforeach; ?>
</table>
<?php endif; ?>
</div>

<div class="card">
<h2>Basic » new proxy vhost</h2>
<form method="post" data-apply>
<?= csrf_field() ?>
<div style="display:grid;grid-template-columns:1fr 1fr 1fr;gap:.75rem">
<div><?php label('FQDN', 'The public name visitors type to reach this site, e.g. photos.example.com. Needs a DNS record pointing at this host; proxied or DNS-only both work.') ?>
<input type="text" name="hostname" required></div>
<div><?php label('Backend URL', 'Where this site\'s app actually runs; the https://ip:port (or http://) visitors should be sent to.') ?>
<input type="text" name="backend" placeholder="https://192.168.1.1:5000" required></div>
<div><?php label('Listen ports', "HTTPS is always on — it is required for anything created by this form. To serve unencrypted content, disable it by hand in the advanced editor below. The optional HTTP listener only generates a redirect to HTTPS. HTTPS serves a self-signed cert until a real one covering this FQDN exists, then upgrades automatically.") ?>
<div style="margin-top:.45rem">
<label style="display:inline-block;margin-right:1rem">
<input type="checkbox" name="port80" value="1" checked> :<?= esc($lh) ?> (HTTP → redirect)</label>
<input type="hidden" name="port443" value="1">
<label style="display:inline-block">
<input type="checkbox" checked disabled> :<?= esc($ls) ?> (HTTPS, required)</label>
</div></div>
</div>
<div style="display:grid;grid-template-columns:1fr 1fr 1fr 1fr;gap:.75rem;margin-top:.75rem">
<div><?php label('WebSockets', 'Enable for apps that use WebSockets: chat, live dashboards, real-time editors. The upgrade traffic is proxied correctly.') ?>
<div style="margin-top:.45rem"><label><input type="checkbox" name="ws" value="1"> forward ws/wss</label></div></div>
<div><?php label('Downstream TLS', 'For https:// apps with self-signed or mismatched certs; accepts their cert as-is. Skip for http:// apps or ones with valid certs.') ?>
<div style="margin-top:.45rem"><label><input type="checkbox" name="no_ssl_check" value="1"> ignore cert errors</label></div></div>
<div><?php label('Sign-in', 'Show the same username/password prompt as the Access Portal before visitors reach the app. Uses the Access Portal credentials from the Settings page. Failed attempts are logged to this vhost\'s error log.') ?>
<div style="margin-top:.45rem"><label><input type="checkbox" name="portal_auth" value="1"> require sign-in</label></div></div>
<div><?php label('Indexing', 'Adds X-Robots-Tag: noindex, nofollow to every response, including proxied and error responses — for apps whose backend does not send it itself.') ?>
<div style="margin-top:.45rem"><label><input type="checkbox" name="noindex" value="1"> send noindex header</label></div></div>
</div>
<p class="hint">Saved to <code>/config/vhosts/&lt;hostname&gt;.conf</code>;
this site's logs go to <code>/config/logs/&lt;fqdn&gt;-*.log</code>. Issue
a cert on the <a href="certbot.php" style="color:#93c5fd">TLS page</a>
first for real HTTPS.</p>
<div><button type="submit" name="save_basic" value="1">Save vhost</button></div>
</form>
</div>

<div class="card">
<h2>Advanced » raw vhost config</h2>
<p class="hint">For full control: any valid Apache config is saved verbatim
to <code>/config/vhosts/&lt;name&gt;.conf</code>. Configs that fail Apache's
configtest are refused.</p>
<form method="post" data-apply>
<?= csrf_field() ?>
<input type="hidden" name="editing" value="<?= esc($editing) ?>">
<label>Vhost name</label>
<input type="text" name="name_raw" value="<?= esc($editing ?: '') ?>" placeholder="myapp" required>
<label>Config</label>
<textarea name="content" rows="14" placeholder="&lt;VirtualHost *:<?= esc($lh) ?>&gt; ..."><?= esc($editContent) ?></textarea>
<div style="margin-top:.6rem"><button type="submit" name="save_raw" value="1">Save raw vhost</button></div>
</form>
</div>

<div class="card">
<p class="hint">For the app server behind this vhost to see real visitor IPs,
the <a href="deploy.php" style="color:#fdba74">Firewall &amp; Docker</a>
page generates a ready-to-adapt config.</p>
</div>
<?php page_foot(); ?>
