<?php
require __DIR__ . '/lib.php';
require_login();

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    csrf_check();
    if (isset($_POST['save_conf'])) {
        $wanPrev = conf_get('PORTAL_WAN', 'no');
        $wan     = !empty($_POST['PORTAL_WAN']) ? 'yes' : 'no';
        $gn      = strtolower(trim($_POST['GATE_HOSTNAME'] ?? ''));
        if ($wan === 'yes' && $gn !== '' && array_filter(vhost_list(), fn($v) => in_array($gn, $v['names'], true))) {
            flash("gate FQDN $gn is already claimed by a proxy vhost — remove the vhost first", false);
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
        // usernames are canonical lowercase — emails-as-usernames stay stable
        // against external IdP claims and case-flipped browser input
        $nu  = strtolower(trim($_POST['new_user'] ?? ''));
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
            // Rotating the credential also drops admin MFA — the new
            // password is unknown to the old secret's holder either way.
            if (admin_mfa() !== null) {
                admin_mfa_save(null);
                auth_log('admin', $_SERVER['REMOTE_ADDR'] ?? '-', $nu, 'mfa-removed (cred-change)');
            }
            session_regenerate_id(true);   // kick any other sessions holding the old creds
            $_SESSION['admin'] = $nu;
            auth_log('admin', $_SERVER['REMOTE_ADDR'] ?? '-', $nu, 'cred-change');
            echo json_encode(['ok' => true]);
        }
        exit;
    } elseif (isset($_POST['amfa_begin']) || isset($_POST['amfa_remove'])) {
        // Admin MFA add/remove — both gated by the current password.
        // begin returns the pending secret (held in session until the code
        // confirms); remove deletes it outright.
        header('Content-Type: application/json');
        $line = trim((string)@file_get_contents(ADMIN_AUTH));
        [$au, $ah] = array_pad(explode(':', $line, 2), 2, '');
        if (!($ah !== '' && password_verify($_POST['cur_pass'] ?? '', $ah))) {
            sleep(1); echo json_encode(['ok' => false, 'err' => 'current password incorrect']); exit;
        }
        if (isset($_POST['amfa_begin'])) {
            $s = $_SESSION['amfa_pending'] = gate_totp_new_secret();
            echo json_encode(['ok' => true, 'raw' => $s,
                'secret' => trim(chunk_split($s, 4, ' ')),
                'uri'    => admin_otpauth_uri($au, $s)]);
        } else {
            admin_mfa_save(null);
            unset($_SESSION['amfa_pending']);
            auth_log('admin', $_SERVER['REMOTE_ADDR'] ?? '-', $au, 'mfa-removed');
            echo json_encode(['ok' => true]);
        }
        exit;
    } elseif (isset($_POST['amfa_confirm'])) {
        // Confirm the pending secret with a live code before persisting —
        // an unproved secret never activates.
        header('Content-Type: application/json');
        $pending = $_SESSION['amfa_pending'] ?? '';
        $m = $pending !== '' ? totp_match($pending, trim($_POST['totp_code'] ?? '')) : null;
        if ($m === null) {
            echo json_encode(['ok' => false, 'err' => $pending === ''
                ? 'setup expired — start over'
                : 'code did not match — check the time on your OTP device']);
        } else {
            $line = trim((string)@file_get_contents(ADMIN_AUTH));
            [$au] = array_pad(explode(':', $line, 2), 2, '');
            admin_mfa_save(['secret' => $pending, 'last_totp' => $m]);
            unset($_SESSION['amfa_pending']);
            auth_log('admin', $_SERVER['REMOTE_ADDR'] ?? '-', $au, 'mfa-added');
            echo json_encode(['ok' => true]);
        }
        exit;
    } elseif (isset($_POST['gc_reset'])) {
        // Admin-driven password reset behind the modal — JSON for fetch().
        // Sets must_reset so the next portal sign-in forces a fresh password
        // (and fresh MFA enrollment for MFA-enabled users).
        header('Content-Type: application/json');
        $u  = strtolower(trim($_POST['gc_user'] ?? ''));
        $p  = $_POST['gc_pass'] ?? '';
        $p2 = $_POST['gc_pass2'] ?? '';
        $users = gate_users();
        if (!isset($users[$u])) {
            echo json_encode(['ok' => false, 'err' => 'no such user']);
        } elseif (strlen($p) < 8) {
            echo json_encode(['ok' => false, 'err' => 'password must be at least 8 characters']);
        } elseif ($p !== $p2) {
            echo json_encode(['ok' => false, 'err' => 'passwords do not match']);
        } else {
            $users[$u] = password_hash($p, PASSWORD_BCRYPT);
            gate_users_save($users);
            $hadMfa = false;
            gate_attrs_update(function(array &$a) use ($u, &$hadMfa) {
                $au = $a[$u] ?? [];
                $hadMfa = !empty($au['mfa']);
                $au['must_reset'] = true;
                if ($hadMfa) { $au['secret'] = ''; $au['last_totp'] = 0; }
                $a[$u] = $au;
            });
            portal_user_log($_SESSION['admin'] ?? 'admin', $_SERVER['REMOTE_ADDR'] ?? '-',
                $u, 'password-reset' . ($hadMfa ? ' + mfa-reset' : ''));
            echo json_encode(['ok' => true]);
        }
        exit;
    } elseif (isset($_POST['gc_save'])) {
        $u = strtolower(trim($_POST['gc_user'] ?? ''));
        $p = $_POST['gc_pass'] ?? '';
        // '|' is the meta-file separator — swap it for '/' so a comment can
        // never corrupt the gate-users.comments line format.
        $c = str_replace('|', '/', substr(
            preg_replace('/[^\x20-\x7E]/', '', trim($_POST['gc_comment'] ?? '')), 0, 80));
        $mfa = !empty($_POST['gc_mfa']);
        $users = gate_users();
        if (!preg_match('/^[a-zA-Z0-9._@+-]+$/', $u)) {
            flash('bad username — letters, digits, . _ - @ + only (email addresses work)', false);
        } elseif (strlen($p) < 8) {
            flash('password must be at least 8 characters', false);
        } elseif (isset($users[$u])) {
            flash("duplicate — $u already exists; use reset password to change it, "
                . "or remove and re-add to change MFA/comment", false);
        } elseif (count($users) >= 50) {
            flash('credential limit reached (50)', false);
        } else {
            $users[$u] = password_hash($p, PASSWORD_BCRYPT);
            gate_users_save($users);
            $meta = gate_meta();
            $meta[$u] = $c;
            gate_meta_save($meta);
            // An issued credential always starts in the must_reset state: the
            // next portal sign-in forces a fresh password, plus MFA enrollment
            // when MFA is required. A re-issued MFA secret is empty — the user
            // enrolls at that forced sign-in.
            gate_attrs_update(function(array &$a) use ($u, $mfa) {
                $au = $a[$u] ?? [];
                $au['mfa']        = $mfa;
                $au['secret']     = '';
                $au['must_reset'] = true;
                $au['last_totp']  = 0;
                $a[$u] = $au;
            });
            portal_user_log($_SESSION['admin'] ?? 'admin', $_SERVER['REMOTE_ADDR'] ?? '-',
                $u, 'created — mfa=' . ($mfa ? 'on' : 'off'));
            flash("gate credential saved for $u — at next sign-in they set a new password"
                . ($mfa ? ' and enroll MFA' : ''), true);
        }
    } elseif (isset($_POST['gc_del'])) {
        $u = strtolower(trim($_POST['gc_del']));
        $users = gate_users();
        if (!isset($users[$u])) {
            flash('no such user', false);
        } else {
            unset($users[$u]);
            gate_users_save($users);
            $meta = gate_meta();
            unset($meta[$u]);
            gate_meta_save($meta);
            gate_attrs_update(function(array &$a) use ($u) {
                unset($a[$u]);
            });
            portal_user_log($_SESSION['admin'] ?? 'admin', $_SERVER['REMOTE_ADDR'] ?? '-', $u, 'deleted');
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
<p class="warn"><strong>Issued passwords are temporary.</strong> A newly added
or admin-reset credential is always forced to set its own password — and
enroll MFA when required — at first sign-in.</p>
<?php $gusers = gate_users(); $gmeta = gate_meta(); $gattrs = gate_attrs(); ?>
<?php if ($gusers): ?>
<table><tr><th>user</th><th>mfa</th><th>comment</th><th></th></tr>
<?php foreach ($gusers as $u => $h):
  $ga   = $gattrs[$u] ?? [];
  $mfaT = !empty($ga['mfa'])
        ? (($ga['secret'] ?? '') !== '' ? 'on' : 'pending setup')
        : '—';
?>
<tr>
  <td><code><?= esc($u) ?></code><?php if (!empty($ga['must_reset'])): ?>
    <span class="badge">reset required</span><?php endif; ?></td>
  <td><?= esc($mfaT) ?></td>
  <td><?= esc($gmeta[$u] ?? '—') ?></td>
  <td style="white-space:nowrap">
    <button type="button" class="secondary gcResetBtn" data-user="<?= esc($u) ?>"
      data-mfa="<?= !empty($ga['mfa']) ? '1' : '' ?>">reset password</button>
    <form method="post" data-apply style="display:inline"><?= csrf_field() ?>
      <button class="danger" name="gc_del" value="<?= esc($u) ?>">remove</button>
    </form>
  </td>
</tr>
<?php endforeach; ?>
</table>
<?php endif; ?>
<form method="post" data-apply>
<?= csrf_field() ?>
<div style="display:grid;grid-template-columns:1fr 1fr auto 1.4fr auto;gap:.75rem;align-items:end">
<div><?php label('Username','Letters, digits, . _ - @ + only — email addresses work. An existing username is refused — use reset password to change it, or remove and re-add to change MFA/comment.') ?>
<input type="text" name="gc_user" required></div>
<div><?php label('Password','At least 8 characters, stored encrypted.') ?>
<input type="password" name="gc_pass" minlength="8" required></div>
<div><?php label('MFA','Require a TOTP second factor for this credential — the user enrolls on next sign-in. Applies to the Access Portal only; sign-in-protected vhosts still ask for the password alone.') ?>
<div style="min-height:2.2rem;display:flex;align-items:center">
<input type="checkbox" name="gc_mfa" value="1" style="width:auto"></div></div>
<div><?php label('Comment','A private note about who this login belongs to; visitors never see it.') ?>
<input type="text" name="gc_comment" maxlength="80"></div>
<div><button type="submit" name="gc_save" value="1">Add user</button></div>
</div>
</form>
</div>

<div id="gcResetModal" style="display:none;position:fixed;inset:0;
  background:rgba(0,0,0,.6);backdrop-filter:blur(4px);z-index:100;
  align-items:center;justify-content:center">
<div class="card" style="width:22rem;margin:0">
  <h3>Reset password — <code id="gcRUser"></code></h3>
  <p class="hint" id="gcRNote">For users with MFA enabled, this also resets
  their MFA — they set it up again at next sign-in.</p>
  <?php label('New password','At least 8 characters. The user is forced to change it on next sign-in.') ?>
  <input type="password" id="gcRPass" autocomplete="new-password">
  <?php label('Confirm new password','') ?>
  <input type="password" id="gcRPass2" autocomplete="new-password">
  <p class="hint" id="gcRErr" style="color:#f87171"></p>
  <div><button type="button" id="gcRSave">Reset password</button>
  <button type="button" class="secondary" id="gcRCancel">Cancel</button></div>
</div>
</div>
<script>
(function(){
  var modal = document.getElementById('gcResetModal'),
      note  = document.getElementById('gcRNote'),
      err   = document.getElementById('gcRErr'),
      user  = '',
      csrf  = document.querySelector('input[name="csrf"]').value;
  function close(){ modal.style.display='none'; err.textContent='';
    document.getElementById('gcRPass').value='';
    document.getElementById('gcRPass2').value=''; }
  document.querySelectorAll('.gcResetBtn').forEach(function(b){
    b.onclick = function(){
      user = b.getAttribute('data-user');
      document.getElementById('gcRUser').textContent = user;
      note.style.display = b.getAttribute('data-mfa') ? '' : 'none';
      modal.style.display = 'flex';
      document.getElementById('gcRPass').focus();
    };
  });
  document.getElementById('gcRCancel').onclick = close;
  document.getElementById('gcRSave').onclick = function(){
    err.textContent = 'saving…';
    var fd = new FormData();
    fd.append('csrf', csrf);
    fd.append('gc_reset', '1');
    fd.append('gc_user', user);
    fd.append('gc_pass', document.getElementById('gcRPass').value);
    fd.append('gc_pass2', document.getElementById('gcRPass2').value);
    fetch('settings.php', {method:'POST', body:fd})
      .then(function(r){ return r.json(); }).then(function(r){
        if (r.ok) location = 'settings.php?gcreset=' + encodeURIComponent(user);
        else err.textContent = r.err || 'reset failed';
      }).catch(function(){ err.textContent = 'request failed'; });
  };
})();
</script>
<?php
if (($_GET['gcreset'] ?? '') !== '') flash('password reset for ' . preg_replace('/[^a-zA-Z0-9._@+-]/', '', $_GET['gcreset']) . ' — they must set a new one at next sign-in');
?>

<div class="card">
<h2>Admin account</h2>
<p class="hint">The login for this admin UI — separate from the visitor
credentials above. Currently signed in as
<code><?= esc($_SESSION['admin'] ?? '') ?></code>; email addresses work as
usernames here too. Changing it asks for your current password first.
<?= admin_mfa() !== null ? 'MFA is <strong>on</strong> — a TOTP code is also required to sign in. Changing the credentials below turns it off; re-add it afterwards.' : 'MFA is off.' ?></p>
<button type="button" id="acctOpen">Change username / password</button>
<button type="button" class="secondary" id="amfaOpen" style="margin-left:.5rem">
  <?= admin_mfa() !== null ? 'Remove MFA' : 'Add MFA' ?></button>
</div>

<div id="amfaModal" style="display:none;position:fixed;inset:0;
  background:rgba(0,0,0,.6);backdrop-filter:blur(4px);z-index:100;
  align-items:center;justify-content:center">
<div class="card" style="width:22rem;margin:0">
  <div id="amfaStep1">
    <h3 id="amfaTitle1">Confirm your current password</h3>
    <input type="password" id="amfaCur" autocomplete="current-password" placeholder="Current password">
    <p class="hint" id="amfaErr1" style="color:#f87171"></p>
    <div><button type="button" id="amfaNext">Continue</button>
    <button type="button" class="secondary" id="amfaCancel1">Cancel</button></div>
  </div>
  <div id="amfaStep2" style="display:none">
    <h3>Set up MFA</h3>
    <p class="hint">Scan with your OTP app — or copy the secret — then enter
    the 6-digit code it shows. The code proves the secret arrived; an
    unconfirmed setup never activates.</p>
    <div id="amfaQr" style="display:flex;justify-content:center;margin:.8rem 0"></div>
    <p id="amfaSecret" style="font-family:ui-monospace,monospace;font-size:.8rem;
      letter-spacing:.1rem;text-align:center;word-break:break-all"></p>
    <input type="text" id="amfaCode" inputmode="numeric" pattern="[0-9]{6}"
      maxlength="6" autocomplete="one-time-code" placeholder="6-digit code">
    <p class="hint" id="amfaErr2" style="color:#f87171"></p>
    <div><button type="button" id="amfaConfirm">Confirm and enable</button>
    <button type="button" class="secondary" id="amfaCancel2">Cancel</button></div>
  </div>
</div>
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

<script src="assets/qrcode.js"></script>
<script>
(function(){
  var amfa = <?= admin_mfa() !== null ? 'true' : 'false' ?>,
      modal2 = document.getElementById('amfaModal'),
      m1 = document.getElementById('amfaStep1'),
      m2 = document.getElementById('amfaStep2'),
      mcur = document.getElementById('amfaCur'),
      me1 = document.getElementById('amfaErr1'),
      me2 = document.getElementById('amfaErr2'),
      csrf2 = document.querySelector('input[name="csrf"]').value;
  function mpost(body, cb){
    var fd = new FormData();
    fd.append('csrf', csrf2);
    for (var k in body) fd.append(k, body[k]);
    fetch('settings.php', {method:'POST', body:fd})
      .then(function(r){ return r.json(); }).then(cb)
      .catch(function(){ cb({ok:false, err:'request failed'}); });
  }
  function mclose(){ modal2.style.display='none'; m1.style.display='';
    m2.style.display='none'; me1.textContent=''; me2.textContent='';
    mcur.value=''; document.getElementById('amfaCode').value=''; }
  document.getElementById('amfaOpen').onclick = function(){
    document.getElementById('amfaTitle1').textContent = amfa
      ? 'Remove MFA — confirm your current password'
      : 'Add MFA — confirm your current password';
    modal2.style.display='flex'; mcur.focus(); };
  document.getElementById('amfaCancel1').onclick = mclose;
  document.getElementById('amfaCancel2').onclick = mclose;
  document.getElementById('amfaNext').onclick = function(){
    me1.textContent = 'checking…';
    if (amfa) {
      mpost({amfa_remove:'1', cur_pass:mcur.value}, function(r){
        if (r.ok) { location = 'settings.php?amfa=removed'; }
        else { me1.textContent = r.err || 'failed'; }
      });
    } else {
      mpost({amfa_begin:'1', cur_pass:mcur.value}, function(r){
        if (r.ok) {
          m1.style.display='none'; m2.style.display='';
          qrcode.stringToBytes = qrcode.stringToBytesFuncs['UTF-8'];
          var qr = qrcode(0, 'M');
          qr.addData(r.uri); qr.make();
          document.getElementById('amfaQr').innerHTML =
            '<div style="background:#fff;padding:.6rem;border-radius:.25rem">'
            + qr.createSvgTag(4, 0) + '</div>';
          document.getElementById('amfaSecret').textContent = r.secret;
          document.getElementById('amfaCode').focus();
        } else { me1.textContent = r.err || 'failed'; }
      });
    }
  };
  document.getElementById('amfaConfirm').onclick = function(){
    me2.textContent = 'checking…';
    mpost({amfa_confirm:'1', totp_code:document.getElementById('amfaCode').value}, function(r){
      if (r.ok) { location = 'settings.php?amfa=added'; }
      else { me2.textContent = r.err || 'failed'; }
    });
  };
})();
</script>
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
if (($_GET['acct'] ?? '') === 'ok') flash('admin credentials updated — any admin MFA was removed; re-add it above');
if (($_GET['amfa'] ?? '') === 'added') flash('MFA enabled for the admin account');
if (($_GET['amfa'] ?? '') === 'removed') flash('admin MFA removed');
page_foot(); ?>
