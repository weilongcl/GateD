<?php
require __DIR__ . '/lib.php';
require_login();

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    csrf_check();
    if (isset($_POST['save_conf'])) {
        $wanPrev = conf_get('PORTAL_WAN', 'no');
        $wan     = !empty($_POST['PORTAL_WAN']) ? 'yes' : 'no';
        $gn      = strtolower(trim($_POST['GATE_HOSTNAME'] ?? ''));
        if ($wan === 'yes' && $gn !== '' && array_filter(vhost_list(), fn($v) => strtolower($v['hostname']) === $gn)) {
            flash("gate FQDN $gn is already a proxy vhost's ServerName — remove the vhost first", false);
        } else {
        $pairs = [
            'PORTAL_WAN='      . $wan,
            'LAN_CIDR='        . trim($_POST['LAN_CIDR'] ?? ''),
            'GATE_HTTP_PORT='  . trim($_POST['GATE_HTTP_PORT'] ?? ''),
            'GATE_HTTPS_PORT=' . trim($_POST['GATE_HTTPS_PORT'] ?? ''),
            'IPV6_ENABLED='    . (!empty($_POST['IPV6_ENABLED']) ? 'yes' : 'no'),
            'LAN6_CIDRS='      . trim($_POST['LAN6_CIDRS'] ?? ''),
            'ALLOW_PERMANENT=' . (!empty($_POST['ALLOW_PERMANENT']) ? 'yes' : 'no'),
        ];
        // FQDN/provider only matter while the portal is exposed; when it is
        // not, the inputs are disabled and the saved values stay as they were.
        if ($wan === 'yes') {
            $pairs[] = 'GATE_HOSTNAME=' . trim($_POST['GATE_HOSTNAME'] ?? '');
            $pairs[] = 'CDN_PROVIDER='  . trim($_POST['CDN_PROVIDER'] ?? 'cloudflare');
        }
        [$rc, $out] = admin_run(array_merge(['conf-set'], $pairs));
        if ($rc === 0) conf_flush();
        flash_apply($out, $rc === 0);
        if ($rc === 0 && $wan !== $wanPrev) {
            // Keep the managed crontab in step: the CDN edge-refresh line is
            // commented (with a marker explaining why) or restored, then the
            // edge allow rules themselves are wiped on disable.
            [, $ct] = admin_run(['cron-get']);
            file_put_contents(STAGE_DIR . '/crontab.new', portal_wan_cron_sync($ct, $wan === 'yes'));
            [$rcw, $outw] = admin_run(['cron-set', STAGE_DIR . '/crontab.new']);
            flash('crontab: ' . $outw, $rcw === 0);
            if ($wan === 'no') {
                [$rcw2, $outw2] = admin_run(['cdn-wipe']);
                flash('CDN edge access: ' . $outw2, $rcw2 === 0);
            } else {
                flash('portal exposure on — the firewall rebuild below restores CDN edge access', true);
            }
        }
        if ($rc === 0 && !empty($_POST['apply_fw'])) {
            [$rc2, $out2] = admin_run(['apply-firewall']);
            flash('firewall: ' . $out2, $rc2 === 0);
        }
        }
    } elseif (isset($_POST['acct_verify']) || isset($_POST['acct_change'])) {
        // Two-stage credential change behind the modal: acct_verify checks the
        // current password; acct_change re-verifies it (never trust the first
        // hop) then applies the new credentials. Both answer JSON for fetch().
        header('Content-Type: application/json');
        $line = trim((string)@file_get_contents(ADMIN_AUTH));
        [$au, $ah] = array_pad(explode(':', $line, 2), 2, '');
        $okcur = $ah !== '' && password_verify($_POST['cur_pass'] ?? '', $ah);
        if (isset($_POST['acct_verify'])) {
            if (!$okcur) sleep(1);
            echo json_encode(['ok' => $okcur]);
            exit;
        }
        if (!$okcur) { sleep(1); echo json_encode(['ok' => false, 'err' => 'current password incorrect']); exit; }
        $nu  = trim($_POST['new_user'] ?? '');
        $np  = $_POST['new_pass'] ?? '';
        $np2 = $_POST['new_pass2'] ?? '';
        if (!preg_match('/^[a-zA-Z0-9._@+-]{1,64}$/', $nu)) {
            echo json_encode(['ok' => false, 'err' => 'username: letters, digits, . _ - @ + only']);
        } elseif (strlen($np) < 8) {
            echo json_encode(['ok' => false, 'err' => 'password must be at least 8 characters']);
        } elseif ($np !== $np2) {
            echo json_encode(['ok' => false, 'err' => 'passwords do not match']);
        } else {
            file_put_contents(ADMIN_AUTH, $nu . ':' . password_hash($np, PASSWORD_BCRYPT) . "\n", LOCK_EX);
            chmod(ADMIN_AUTH, 0640);
            session_regenerate_id(true);   // kick any other sessions holding the old creds
            $_SESSION['admin'] = $nu;
            auth_log('admin', $_SERVER['REMOTE_ADDR'] ?? '-', $nu, 'cred-change');
            echo json_encode(['ok' => true]);
        }
        exit;
    } elseif (isset($_POST['gc_save'])) {
        $u = trim($_POST['gc_user'] ?? '');
        $p = $_POST['gc_pass'] ?? '';
        $c = substr(preg_replace('/[^\x20-\x7E]/', '', trim($_POST['gc_comment'] ?? '')), 0, 80);
        $users = gate_users();
        if (!preg_match('/^[a-zA-Z0-9._@+-]+$/', $u)) {
            flash('bad username — letters, digits, . _ - @ + only (email addresses work)', false);
        } elseif (strlen($p) < 8) {
            flash('password must be at least 8 characters', false);
        } elseif (!isset($users[$u]) && count($users) >= 50) {
            flash('credential limit reached (50)', false);
        } else {
            $users[$u] = password_hash($p, PASSWORD_BCRYPT);
            gate_users_save($users);
            $meta = gate_meta();
            $meta[$u] = $c;
            gate_meta_save($meta);
            flash("gate credential saved for $u", true);
        }
    } elseif (isset($_POST['gc_del'])) {
        $u = trim($_POST['gc_del']);
        $users = gate_users();
        if (!isset($users[$u])) {
            flash('no such user', false);
        } elseif (count($users) <= 1) {
            flash('refusing to remove the last gate credential', false);
        } else {
            unset($users[$u]);
            gate_users_save($users);
            $meta = gate_meta();
            unset($meta[$u]);
            gate_meta_save($meta);
            flash("gate credential removed for $u", true);
        }
    }
    // PRG — back-nav/refresh must never show the pre-save snapshot.
    header('Location: settings.php'); exit;
}

page_head('Settings');
?>
<h1>Settings</h1>
<div class="card">
<h2>GateD configuration</h2>
<p class="hint">Everything here saves to <code>/config/gated.conf</code>
and is validated before it lands; bad values are refused.</p>
<form method="post" data-apply>
<?= csrf_field() ?>
<?php $portalWan = conf_get('PORTAL_WAN', 'no') === 'yes'; ?>
<?php label('Internet exposure','When on, the selected CDN&#39;s edge ranges are allowed to reach the Access Portal so visitors can whitelist themselves, and the CDN range-refresh cron runs. When off, the portal answers only your LAN and already-whitelisted IPs: the CDN allow rules are removed on save and the refresh job is commented out of the crontab. Turning it off again wipes the CDN rules immediately.') ?>
<label><input type="checkbox" name="PORTAL_WAN" value="1" id="portalWan" <?= $portalWan ? 'checked' : '' ?>>
  Expose the Access Portal to the internet via the CDN</label>
<div id="portalWanFields" style="<?= $portalWan ? '' : 'opacity:.45' ?>">
<?php label('GateD FQDN + CDN provider','The public address visitors use to reach the Access Portal, e.g. gate.example.com — needs a proxied DNS record through the selected CDN pointing at your WAN IP. The provider choice controls which edge IP ranges may reach the portal and which header carries the visitor&#39;s real IP.') ?>
<div style="display:grid;grid-template-columns:2fr 1fr;gap:.75rem">
<div><input type="text" name="GATE_HOSTNAME" id="gateHostname" value="<?= esc(conf_get('GATE_HOSTNAME')) ?>" <?= $portalWan ? '' : 'disabled' ?>></div>
<div><select name="CDN_PROVIDER" id="cdnProvider" <?= $portalWan ? '' : 'disabled' ?>>
<?php $cdnCur = conf_get('CDN_PROVIDER', 'cloudflare');
foreach (['cloudflare' => 'Cloudflare', 'cloudfront' => 'AWS CloudFront', 'gcore' => 'Gcore'] as $v => $n): ?>
<option value="<?= $v ?>" <?= $cdnCur === $v ? 'selected' : '' ?>><?= $n ?></option>
<?php endforeach; ?>
</select></div>
</div>
</div>
<script>
document.getElementById('portalWan').addEventListener('change', function(){
  var box = document.getElementById('portalWanFields');
  box.style.opacity = this.checked ? '' : '.45';
  document.getElementById('gateHostname').disabled = !this.checked;
  document.getElementById('cdnProvider').disabled  = !this.checked;
});
</script>
<?php label('GateD publish ports','The ports this host listens on for portal traffic; the router sends WAN:443/80 here. These only fill in the generated blocks on the Firewall & Docker page, so after changing them, re-apply what it generates.') ?>
<div style="display:grid;grid-template-columns:1fr 1fr;gap:.75rem">
<div>HTTPS publish<input type="number" name="GATE_HTTPS_PORT" min="1" max="65535" value="<?= esc(conf_get('GATE_HTTPS_PORT', '5443')) ?>"></div>
<div>HTTP publish<input type="number" name="GATE_HTTP_PORT" min="1" max="65535" value="<?= esc(conf_get('GATE_HTTP_PORT', '580')) ?>"></div>
</div>

<?php label('LAN whitelist CIDRs (comma- or space-separated, always allowed)','Your home network plus any other ranges that should always get through, e.g. an office range or a site-to-site VPN. Devices on these pass without signing in. Detected from the LAN interface by default.') ?>
<input type="text" name="LAN_CIDR" value="<?= esc(conf_get('LAN_CIDR', '192.168.0.0/16')) ?>">

<?php label('IPv6 lockdown','Applies the same gate rules to IPv6 traffic. Only turn this on if your host actually has a public IPv6 address.') ?>
<label><input type="checkbox" name="IPV6_ENABLED" value="1"
  <?= conf_get('IPV6_ENABLED') === 'yes' ? 'checked' : '' ?>> IPv6 lockdown (ip6tables mirror)</label>
<?php label('LAN v6 CIDRs (comma- or space-separated)','IPv6 ranges that always get through. Keep fe80::/10 (link-local) included or IPv6 networking on the LAN breaks.') ?>
<input type="text" name="LAN6_CIDRS" value="<?= esc(conf_get('LAN6_CIDRS', 'fe80::/10')) ?>">

<?php label('Permanent option','Adds ?permanent=1 to the portal URL, revealing a never-expire option when whitelisting. Leave it off for regular users.') ?>
<label><input type="checkbox" name="ALLOW_PERMANENT" value="1"
  <?= conf_get('ALLOW_PERMANENT') === 'yes' ? 'checked' : '' ?>>
  Allow hidden <code>?permanent=1</code> admin option on the Access Portal</label>

<?php label('Apply now','Applies the new rules the moment you save. Uncheck to stage them for the next restart.') ?>
<label><input type="checkbox" name="apply_fw" value="1" checked>
  Rebuild firewall after save</label>
<div style="margin-top:.8rem"><button type="submit" name="save_conf" value="1">Save</button></div>
</form>
</div>

<div class="card">
<h2>Access Portal credentials (basic auth)</h2>
<p class="hint">The logins visitors use at the Access Portal to whitelist
their IP, separate from the admin login. Give each person their own
credential so one can be revoked without affecting the rest; the comment is
a private note, never shown to them. Passwords are stored encrypted in
<code>/config/auth/.htpasswd-gate</code>.</p>
<?php $gusers = gate_users(); $gmeta = gate_meta(); ?>
<?php if ($gusers): ?>
<table><tr><th>user</th><th>comment</th><th></th></tr>
<?php foreach ($gusers as $u => $h): ?>
<tr>
  <td><code><?= esc($u) ?></code></td>
  <td><?= esc($gmeta[$u] ?? '—') ?></td>
  <td><?php if (count($gusers) > 1): ?>
    <form method="post" data-apply style="display:inline"><?= csrf_field() ?>
      <button class="danger" name="gc_del" value="<?= esc($u) ?>">remove</button>
    </form><?php else: ?><span class="hint">last credential</span><?php endif; ?>
  </td>
</tr>
<?php endforeach; ?>
</table>
<?php endif; ?>
<form method="post" data-apply>
<?= csrf_field() ?>
<div style="display:grid;grid-template-columns:1fr 1fr 1.4fr auto;gap:.75rem;align-items:end">
<div><?php label('Username','Letters, digits, . _ - @ + only — email addresses work. Saving a username that already exists resets its password and comment.') ?>
<input type="text" name="gc_user" required></div>
<div><?php label('Password','At least 8 characters, stored encrypted.') ?>
<input type="password" name="gc_pass" minlength="8" required></div>
<div><?php label('Comment','A private note about who this login belongs to; visitors never see it.') ?>
<input type="text" name="gc_comment" maxlength="80"></div>
<div><button type="submit" name="gc_save" value="1">Add / update</button></div>
</div>
</form>
</div>

<div class="card">
<h2>Admin account</h2>
<p class="hint">The login for this admin UI — separate from the visitor
credentials above. Currently signed in as
<code><?= esc($_SESSION['admin'] ?? '') ?></code>; email addresses work as
usernames here too. Changing it asks for your current password first.</p>
<button type="button" id="acctOpen">Change username / password</button>
</div>

<div id="acctModal" style="display:none;position:fixed;inset:0;
  background:rgba(0,0,0,.6);backdrop-filter:blur(4px);z-index:100;
  align-items:center;justify-content:center">
<div class="card" style="width:22rem;margin:0">
  <div id="acctStep1">
    <h3>Confirm your current password</h3>
    <input type="password" id="acctCur" autocomplete="current-password" placeholder="Current password">
    <p class="hint" id="acctErr1" style="color:#f87171"></p>
    <div><button type="button" id="acctNext">Continue</button>
    <button type="button" class="secondary" id="acctCancel1">Cancel</button></div>
  </div>
  <div id="acctStep2" style="display:none">
    <h3>New credentials</h3>
    <?php label('New username','Letters, digits, . _ - @ + — email addresses work.') ?>
    <input type="text" id="acctUser" value="<?= esc($_SESSION['admin'] ?? '') ?>" autocomplete="off">
    <?php label('New password','At least 8 characters.') ?>
    <input type="password" id="acctPass" autocomplete="new-password">
    <?php label('Confirm new password','') ?>
    <input type="password" id="acctPass2" autocomplete="new-password">
    <p class="hint" id="acctErr2" style="color:#f87171"></p>
    <div><button type="button" id="acctSave">Change credentials</button>
    <button type="button" class="secondary" id="acctCancel2">Cancel</button></div>
  </div>
</div>
</div>

<script>
(function(){
  var modal = document.getElementById('acctModal'),
      s1 = document.getElementById('acctStep1'),
      s2 = document.getElementById('acctStep2'),
      cur = document.getElementById('acctCur'),
      e1 = document.getElementById('acctErr1'),
      e2 = document.getElementById('acctErr2'),
      csrf = document.querySelector('input[name="csrf"]').value;
  function post(body, cb){
    var fd = new FormData();
    fd.append('csrf', csrf);
    for (var k in body) fd.append(k, body[k]);
    fetch('settings.php', {method:'POST', body:fd})
      .then(function(r){ return r.json(); }).then(cb)
      .catch(function(){ cb({ok:false, err:'request failed'}); });
  }
  function close(){ modal.style.display='none'; s1.style.display=''; s2.style.display='none';
    e1.textContent=''; e2.textContent=''; cur.value=''; }
  document.getElementById('acctOpen').onclick = function(){
    modal.style.display='flex'; cur.focus(); };
  document.getElementById('acctCancel1').onclick = close;
  document.getElementById('acctCancel2').onclick = close;
  document.getElementById('acctNext').onclick = function(){
    e1.textContent = 'checking…';
    post({acct_verify:'1', cur_pass:cur.value}, function(r){
      if (r.ok) { s1.style.display='none'; s2.style.display='';
                  document.getElementById('acctUser').focus(); }
      else { e1.textContent = 'incorrect password'; }
    });
  };
  document.getElementById('acctSave').onclick = function(){
    e2.textContent = 'saving…';
    post({acct_change:'1', cur_pass:cur.value,
          new_user:document.getElementById('acctUser').value,
          new_pass:document.getElementById('acctPass').value,
          new_pass2:document.getElementById('acctPass2').value}, function(r){
      if (r.ok) { location = 'settings.php?acct=ok'; }
      else { e2.textContent = r.err || 'change failed'; }
    });
  };
})();
</script>
<?php
if (($_GET['acct'] ?? '') === 'ok') flash('admin credentials updated');
page_foot(); ?>
