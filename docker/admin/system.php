<?php
require __DIR__ . '/lib.php';
require_login();

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    csrf_check();
    if (isset($_POST['backup'])) {
        // tar streams straight to the browser — nothing is staged on disk.
        header('Content-Type: application/gzip');
        header('Content-Disposition: attachment; filename="gated-backup-'
            . date('Ymd-His') . '.tar.gz"');
        passthru('sudo /usr/local/sbin/gate-admin.sh backup-stream');
        exit;
    }
    if (isset($_POST['restart'])) {
        // Keep running if the client connection dies mid-request — the kill
        // below severs it before a response can flush.
        ignore_user_abort(true);
        admin_run(['restart']);
        flash('Restart requested — the container is going down. Wait ~10s then reload.', true);
    } elseif (isset($_POST['cert_regen'])) {
        [$rc, $out] = admin_run(['admin-cert', 'force']);
        flash($out, $rc === 0);
    } elseif (isset($_POST['restore'])) {
        $f = $_FILES['bk'] ?? null;
        $head = $f && is_uploaded_file($f['tmp_name']) ? (string)file_get_contents($f['tmp_name'], false, null, 0, 2) : '';
        if (!$f || $f['error'] !== UPLOAD_ERR_OK) {
            flash('upload failed', false);
        } elseif ($f['size'] > 200 * 1024 * 1024) {
            flash('file too large (200MB max)', false);
        } elseif (!preg_match('/\.(tar\.gz|tgz)$/i', $f['name'])) {
            flash('file must be a .tar.gz archive', false);
        } elseif ($head !== "\x1f\x8b") {
            flash('not a gzip archive', false);
        } else {
            $name = 'restore-' . date('Ymd-His') . '.tar.gz';
            move_uploaded_file($f['tmp_name'], STAGE_DIR . "/$name");
            [$rc, $out] = admin_run(['backup-restore', $name]);
            flash($out, $rc === 0);
        }
    }
    header('Location: system.php'); exit;
}

[$rc, $statusOut] = admin_run(['status']);
$status = [];
foreach (explode("\n", $statusOut) as $line) {
    if (strpos($line, '=') !== false) {
        [$k, $v] = explode('=', $line, 2);
        $status[$k] = $v;
    }
}
page_head('System');
?>
<h1>System</h1>
<div class="card">
<h2>Restart container</h2>
<p class="hint">Checks your config before restarting — if something's broken,
the error will be shown here instead of the container getting stuck in a
restart loop. Docker is what brings the container back, so a restart
policy is required: <code>restart: always</code> or
<code>restart: unless-stopped</code> in compose. Both revive it after
reboot and after this button; <code>always</code> also restarts a
container that was stopped manually. If the container exits and stays
down, check
<code>docker inspect GateD --format '{{.HostConfig.RestartPolicy.Name}}'</code>.</p>
<form method="post" onsubmit="return gateRestart(this)">
<?= csrf_field() ?>
<input type="hidden" name="restart" value="1">
<button type="submit" class="danger">Restart container</button>
</form>
<div id="restartWait" style="display:none;position:fixed;inset:0;background:rgba(9,11,17,.85);z-index:99;align-items:center;justify-content:center">
<div class="card" style="max-width:26rem;text-align:center">
<h2>Restarting&hellip;</h2>
<p class="hint">The container is cycling &mdash; polling the dashboard every
2s and reloading when it answers<span id="rwTries"></span>. If nothing
happens after ~60s, check the restart policy on the host:
<code>docker inspect GateD --format '{{.HostConfig.RestartPolicy.Name}}'</code>
&mdash; needs <code>always</code> or <code>unless-stopped</code>.</p>
</div>
</div>
<script>
function gateRestart(f){
  if (!confirm('Restart the container now? The UI will be unreachable until it comes back up. Docker must revive it — needs restart: always or unless-stopped.')) return false;
  document.getElementById('restartWait').style.display = 'flex';
  var tries = 0, triesEl = document.getElementById('rwTries');
  fetch('system.php', {method:'POST', body:new FormData(f), credentials:'same-origin'}).catch(function(){});
  setInterval(function(){
    triesEl.textContent = ' (try ' + (++tries) + ')';
    fetch('index.php', {credentials:'same-origin', cache:'no-store'})
      .then(function(r){ if (r.ok) location.href = 'index.php'; })
      .catch(function(){});
  }, 2000);
  return false;
}
</script>
</div>

<div class="card">
<h2>Admin TLS certificate</h2>
<table>
<tr><th>cert</th><td><code>/config/certs/admin.crt</code></td></tr>
<tr><th>key</th><td><code>/config/certs/admin.key</code></td></tr>
<tr><th>expires</th><td><?= esc($status['admin_cert_expiry'] ?? '?') ?></td></tr>
<tr><th>SHA256 fingerprint</th><td style="word-break:break-all"><code><?= esc($status['admin_cert_fp'] ?? '?') ?></code></td></tr>
</table>
<p class="hint">A self-signed cert generated at first boot; the browser
warning is expected and safe to proceed past. To use your own, drop
<code>admin.crt</code>/<code>admin.key</code> PEM files into
<code>/config/certs/</code> and restart. Regenerate if this host's LAN IP
changed (it is written into the cert). Do not expose this port outside
the LAN.</p>
<form method="post" data-apply>
<?= csrf_field() ?>
<button type="submit" name="cert_regen" value="1" class="secondary">Regenerate certificate</button>
</form>
</div>

<div class="card">
<h2>Backup</h2>
<p class="hint">Downloads all of <code>/config</code> — settings, vhosts,
certs, whitelist state, cron — <strong>except logs and the admin
password</strong>. The archive streams straight to your browser; nothing is
stored on the host. Take one before software updates.</p>
<form method="post">
<?= csrf_field() ?>
<div><button type="submit" name="backup" value="1">Create &amp; download backup</button></div>
</form>
</div>

<div class="card">
<h2>Restore</h2>
<p class="hint">Uploads a backup archive and applies it over the current
config. The admin password is always kept as-is. Restart the container
afterwards to fully apply.</p>
<form method="post" enctype="multipart/form-data" data-apply
  onsubmit="return confirm('Restore this archive over the current config? The admin password is kept as-is.')">
<?= csrf_field() ?>
<div style="display:flex;gap:.6rem;align-items:center">
<label class="btn" style="cursor:pointer;margin:0">Choose archive…
  <input type="file" name="bk" id="bkFile" accept=".gz,.tgz" style="display:none"></label>
<span id="bkName" class="hint" style="text-transform:none;letter-spacing:0;margin:0">no file chosen</span>
<button type="submit" name="restore" id="restoreBtn" value="1" disabled>Restore</button>
</div>
<script>
document.getElementById('bkFile').addEventListener('change', function(){
  var ok = this.files.length > 0;
  document.getElementById('bkName').textContent = ok ? this.files[0].name : 'no file chosen';
  document.getElementById('restoreBtn').disabled = !ok;
});
</script>
</form>
</div>

<div class="card">
<h2>Software updates</h2>
<table>
<tr><th>image build</th><td><?= esc($status['image_build'] ?? '?') ?></td></tr>
<tr><th>debian</th><td><?= esc($status['debian'] ?? '?') ?></td></tr>
<tr><th>apache</th><td><?= esc($status['apache'] ?? '?') ?></td></tr>
<tr><th>certbot</th><td><?= esc($status['certbot'] ?? '?') ?></td></tr>
</table>
<p class="hint"><strong>Restarting does not update packages</strong>; they are
baked into the image at build time. To pull the latest while keeping all of
<code>/config</code>, run on the host:</p>
<pre>cd docker && ./reimage.sh          # pull + rebuild + recreate
./reimage.sh --no-cache    # full from-scratch rebuild</pre>
</div>
<?php page_foot(); ?>
