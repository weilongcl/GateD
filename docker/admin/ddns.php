<?php
require __DIR__ . '/lib.php';
require_login();

$PROVIDERS = [
    'cloudflare' => 'Cloudflare',
    'dyndns'     => 'DynDNS protocol (No-IP, ChangeIP, HE, Namecheap…)',
    'duckdns'    => 'DuckDNS',
    'desec'      => 'deSEC',
    'custom'     => 'Custom URL template',
];

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    csrf_check();
    if (isset($_POST['save_enabled'])) {
        $new    = !empty($_POST['DDNS_ENABLED']) ? 'yes' : 'no';
        $prev   = conf_get('DDNS_ENABLED') === 'yes' ? 'yes' : 'no';
        [$rc, $out] = admin_run(['conf-set', 'DDNS_ENABLED=' . $new]);
        if ($rc === 0) conf_flush();
        flash_apply($out, $rc === 0);
        if ($rc === 0 && $new !== $prev) {
            // Keep the managed crontab in step — same mechanism as the CDN
            // refresh line: commented with a marker while disabled.
            [, $ct] = admin_run(['cron-get']);
            file_put_contents(STAGE_DIR . '/crontab.new', ddns_cron_sync($ct, $new === 'yes'));
            [$rcw, $outw] = admin_run(['cron-set', STAGE_DIR . '/crontab.new']);
            flash('crontab: ' . $outw, $rcw === 0);
        }
    } elseif (isset($_POST['add_entry'])) {
        [$rc, $out] = admin_run(['ddns-add',
            trim($_POST['DDNS_PROVIDER'] ?? ''),
            trim($_POST['DDNS_HOSTNAME'] ?? ''),
            trim($_POST['DDNS_ZONE'] ?? ''),
            trim($_POST['DDNS_USER'] ?? ''),
            trim($_POST['DDNS_PASS'] ?? ''),
            trim($_POST['DDNS_TOKEN'] ?? ''),
            trim($_POST['DDNS_URL'] ?? ''),
        ]);
        flash_apply($out, $rc === 0);
    } elseif (isset($_POST['del_entry'])) {
        [$rc, $out] = admin_run(['ddns-del', (string)(int)$_POST['del_entry']]);
        flash_apply($out, $rc === 0);
    } elseif (isset($_POST['run_entry'])) {
        [$rc, $out] = admin_run(['ddns-run', '--entry', (string)(int)$_POST['run_entry'], '--force']);
        flash_apply($out, $rc === 0);
    } elseif (isset($_POST['run_all'])) {
        [$rc, $out] = admin_run(['ddns-run', '--force']);
        flash_apply($out, $rc === 0);
    }
    header('Location: ddns.php'); exit;
}

// Entry list via the privileged side — the tsv is root-owned 0600.
// Columns: idx, provider, hostnames, zone, user, pass(set|-), token(set|-), url
$entries = [];
[$lrc, $lout] = admin_run(['ddns-list']);
foreach (explode("\n", $lout) as $line) {
    // url is the last field and commonly empty — only strip the newline,
    // never trim(), or the row collapses to 7 fields and gets dropped.
    $f = array_pad(explode("\t", rtrim($line, "\r\n")), 8, '');
    if (ctype_digit($f[0]) && $f[1] !== '') {
        $entries[] = ['n' => $f[0], 'prov' => $f[1], 'hosts' => $f[2],
                      'zone' => $f[3], 'user' => $f[4], 'pass' => $f[5],
                      'token' => $f[6], 'url' => $f[7]];
    }
}

$log = LOGS_DIR . '/ddns.log';
$tail = is_file($log) ? implode('', array_slice(file($log) ?: [], -20)) : '';
$enabled = conf_get('DDNS_ENABLED') === 'yes';
$legacy = !$entries && conf_get('DDNS_HOSTNAME') !== '';

page_head('Dynamic DNS');
?>
<h1>Dynamic DNS</h1>
<div class="card">
<h2>DDNS updater</h2>
<p class="hint">Keeps DNS records pointed at this host's public IPv4 — handy
when the WAN IP changes and the portal or forwards resolve by name. The
check runs on the schedule set on the Cron page; each entry only calls its
provider when the detected IP actually changed (Run now works regardless).</p>
<form method="post" data-apply style="margin:0">
<?= csrf_field() ?>
<label><input type="checkbox" name="DDNS_ENABLED" value="1"
  <?= $enabled ? 'checked' : '' ?>> Enable scheduled DDNS updates</label>
<button type="submit" name="save_enabled" value="1" style="margin-left:1rem">Save</button>
</form>
</div>

<div class="card">
<h2>Entries</h2>
<?php if ($legacy): ?>
<div class="warn"><strong>Legacy single-provider config is still active.</strong>
The old DDNS_* settings keep working until you add your first entry below —
once an entry exists, the entries list takes over and the conf values are ignored.</div>
<?php endif; ?>
<?php if (!$entries && !$legacy): ?>
<p class="hint">(none yet — add one below)</p>
<?php else: ?>
<table>
<tr><th>#</th><th>provider</th><th>hostname(s)</th><th>account</th><th>creds</th><th></th></tr>
<?php foreach ($entries as $e): ?>
<tr>
  <td><?= esc($e['n']) ?></td>
  <td><code><?= esc($e['prov']) ?></code></td>
  <td><code><?= esc($e['hosts']) ?></code>
    <?= $e['zone'] !== '' ? '<br><span class="hint">zone ' . esc($e['zone']) . '</span>' : '' ?></td>
  <td><?= esc($e['user'] !== '' ? $e['user'] : '—') ?>
    <?= $e['url'] !== '' ? '<br><span class="hint">' . esc($e['url']) . '</span>' : '' ?></td>
  <td><span class="hint">pass <?= esc($e['pass']) ?> · token <?= esc($e['token']) ?></span></td>
  <td><form method="post" data-apply style="display:inline"><?= csrf_field() ?>
    <button class="secondary" name="run_entry" value="<?= esc($e['n']) ?>">run now</button>
    <button class="danger" name="del_entry" value="<?= esc($e['n']) ?>">remove</button>
  </form></td>
</tr>
<?php endforeach; ?>
</table>
<form method="post" data-apply style="margin-top:.75rem"><?= csrf_field() ?>
<button class="secondary" name="run_all" value="1">run all now</button>
</form>
<?php endif; ?>
</div>

<div class="card">
<h2>Add an entry</h2>
<p class="warn"><strong>Recommended: one record, many names.</strong>
The simplest setup is a single entry updating one FQDN (e.g.
<code>home.example.com</code>), with your other names CNAMEd to it in DNS —
then only one API call is ever needed. Comma-separating hostnames or adding
multiple entries works too; it just means more provider calls per pass.</p>
<p class="hint">Saving adds a new provider entry to the list above — it does
not overwrite existing ones. Separate multiple hostnames with commas; each
is updated in its own provider call and logged separately.</p>
<form method="post" data-apply>
<?= csrf_field() ?>
<?php label('Provider','Which service holds the record. DynDNS protocol covers No-IP, ChangeIP, Hurricane Electric, Namecheap and most others — their update endpoints all speak the same API.') ?>
<select name="DDNS_PROVIDER" id="ddnsProv">
<?php foreach ($PROVIDERS as $v => $n): ?>
<option value="<?= $v ?>"><?= $n ?></option>
<?php endforeach; ?>
</select>

<div data-prov="cloudflare dyndns duckdns desec custom">
<?php label('Hostname(s)','The record(s) to keep updated, e.g. home.example.com or several comma-separated names. For DuckDNS use just the subdomain label if that is what your dashboard shows.') ?>
<input type="text" name="DDNS_HOSTNAME" placeholder="home.example.com, vpn.example.com" required>
</div>

<div data-prov="cloudflare">
<?php label('Zone name (Cloudflare)','The domain zone containing the record, e.g. example.com. The API token must have Zone.DNS Edit on this zone.') ?>
<input type="text" name="DDNS_ZONE">
</div>

<div data-prov="dyndns custom">
<?php label('Username','The update account username. For deSEC-style providers this is usually the hostname itself; leave empty for token-only APIs.') ?>
<input type="text" name="DDNS_USER" autocomplete="off">
</div>

<div data-prov="dyndns custom">
<?php label('Password','The update account password or update secret. Stored in the entries file on this host.') ?>
<input type="password" name="DDNS_PASS" autocomplete="new-password">
</div>

<div data-prov="cloudflare duckdns desec custom">
<?php label('API token','Provider API token — Cloudflare API token (Zone.DNS Edit), DuckDNS account token, or deSEC token.') ?>
<input type="password" name="DDNS_TOKEN" autocomplete="new-password">
</div>

<div data-prov="dyndns custom">
<?php label('Update URL','For DynDNS protocol: the endpoint base, e.g. https://dynupdate.no-ip.com/nic/update — hostname and myip are appended automatically. For custom: a full template where {IP} {HOSTNAME} {USER} {PASS} {TOKEN} get substituted (HOSTNAME is replaced per name).') ?>
<input type="text" name="DDNS_URL" placeholder="https://dynupdate.no-ip.com/nic/update">
</div>

<div style="margin-top:.8rem">
<button type="submit" name="add_entry" value="1">Add entry</button>
</div>
</form>
</div>

<div class="card">
<h2>Recent DDNS activity</h2>
<p class="hint">Last 20 lines of <code>ddns.log</code> — format:
<code>time | provider | hostname | detected IP | result</code>. The file
rotates with everything else under <code>/config/logs/</code>.</p>
<pre><?= esc($tail ?: '# (no DDNS activity yet)') ?></pre>
</div>

<script>
(function(){
  var sel = document.getElementById('ddnsProv');
  function sync(){
    var p = sel.value;
    document.querySelectorAll('[data-prov]').forEach(function(d){
      d.style.display = d.getAttribute('data-prov').split(' ').indexOf(p) >= 0 ? '' : 'none';
    });
  }
  sel.addEventListener('change', sync); sync();
})();
</script>
<?php page_foot(); ?>
