<?php
require __DIR__ . '/lib.php';
require_login();

$jid = $_GET['job'] ?? '';

// Per-cert renew button on the existing-certs table — a real certbot renew
// job scoped to that lineage via --cert-name. renew_all runs a bare
// `certbot renew`, which renews every due lineage in one pass.
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['renew_cert'])) {
    csrf_check();
    $cn = basename(trim($_POST['renew_cert']));
    if (!is_dir(CONFIG_DIR . "/letsencrypt/live/$cn")) {
        flash('no installed cert named ' . $cn, false);
    } else {
        $jid = job_start('certbot', ['renew', '--non-interactive', '--cert-name', $cn]);
        header("Location: certbot.php?job=$jid");
        exit;
    }
}
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['renew_all'])) {
    csrf_check();
    $jid = job_start('certbot', ['renew', '--non-interactive']);
    header("Location: certbot.php?job=$jid");
    exit;
}
// Per-cert remove — certbot delete drops live/archive/renewal for the
// lineage. Anything still pointing at it (vhost SSLCertificateFile paths,
// the gate cert symlinks) is reset to the self-signed admin pair by the
// post-job; the confirm prompt lists current users of the lineage.
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['delete_cert'])) {
    csrf_check();
    $cn = basename(trim($_POST['delete_cert']));
    if (!is_dir(CONFIG_DIR . "/letsencrypt/live/$cn")) {
        flash('no installed cert named ' . $cn, false);
    } else {
        $jid = job_start('certbot', ['delete', '--non-interactive', '--cert-name', $cn]);
        header("Location: certbot.php?job=$jid");
        exit;
    }
}

// certbot always runs certonly --apache here — never `run` with the apache
// installer, which writes *-le-ssl.conf twins on :443 and rewrites generated
// vhosts that entrypoint/vhost-save regenerate anyway. Install happens via
// GateD's own post-job relink hooks (best effort, vhosts it can find).
function cb_args(string $domains, string $email, bool $dry, string $lin = ''): array {
    $a = ['certonly', '--apache', '--non-interactive', '--agree-tos',
          '--http-01-port', conf_get('GATE_HTTP_LISTEN', '580'),
          '-d', $domains];
    if ($email !== '') { $a[] = '-m'; $a[] = $email; }
    else               { $a[] = '--register-unsafely-without-email'; }
    // Bundling into an existing lineage grows it in place.
    if ($lin !== '') { $a[] = '--cert-name'; $a[] = $lin; $a[] = '--expand'; }
    if ($dry) $a[] = '--dry-run';
    return $a;
}

if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['test'])) {
    csrf_check();
    $domains = trim($_POST['domains'] ?? '');
    $email   = trim($_POST['email'] ?? '');
    $lin     = '';
    // lineage_sel is d:<domain> for bundles; resolve it to the lineage it grows
    if (preg_match('/^d:(.+)$/', (string)($_POST['lineage_sel'] ?? ''), $m)) {
        foreach (glob(CONFIG_DIR . '/letsencrypt/live/*', GLOB_ONLYDIR) ?: [] as $d) {
            $names = cert_names($d);
            if ($names && count(explode('.', basename($d))) >= 2
                && implode('.', array_slice(explode('.', strtolower($names[0])), -2)) === $m[1]) {
                $lin = basename($d);
                break;
            }
        }
    }
    if (!preg_match('/^[a-z0-9.,*-]+$/i', $domains)) {
        flash('domains: comma-separated DNS names only', false);
    } elseif ($email !== '' && !filter_var($email, FILTER_VALIDATE_EMAIL)) {
        flash('bad email', false);
    } else {
        unset($_SESSION['cb_tested']);
        $jid = job_start('certbot', cb_args($domains, $email, true, $lin));
        $_SESSION['cb_tested'] = ['jid' => $jid, 'domains' => $domains, 'email' => $email, 'lin' => $lin];
        header("Location: certbot.php?job=$jid");
        exit;
    }
}

// Save only exists for the exact domain set that just passed a dry run —
// the session pairing is enforced server-side, not just by a disabled UI.
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['save'])) {
    csrf_check();
    $t = $_SESSION['cb_tested'] ?? null;
    unset($_SESSION['cb_tested']);
    if (!$t || job_status($t['jid']) !== 'done') {
        flash('test has not passed — run the dry run first', false);
    } else {
        $jid = job_start('certbot', cb_args($t['domains'], $t['email'], false, $t['lin'] ?? ''));
        header("Location: certbot.php?job=$jid");
        exit;
    }
}

// Installed lineages -> covered DNS names; drives the FQDN auto-fill.
$live = glob(CONFIG_DIR . '/letsencrypt/live/*', GLOB_ONLYDIR) ?: [];
$lineage_doms = [];
foreach ($live as $d) {
    $n = cert_names($d);
    if ($n) $lineage_doms[basename($d)] = implode(',', $n);
}
// Group every known public name by its registrable-ish domain (last two
// labels) — one cert per domain bundles the portal, vhosts and existing
// lineage names into a single common cert instead of scattering them.
$gate_fqdn = strtolower(conf_get('GATE_HOSTNAME'));
$dom_names = [];
$dom_lin   = [];
$add_name = function (string $n) use (&$dom_names): void {
    $n = strtolower(trim($n));
    if ($n === '') return;
    $p = explode('.', $n);
    $dom_names[count($p) >= 2 ? implode('.', array_slice($p, -2)) : $n][$n] = true;
};
foreach ($lineage_doms as $cn => $doms) {
    $first = '';
    foreach (explode(',', $doms) as $n) { $add_name($n); if ($first === '') $first = $n; }
    $p = explode('.', $first);
    $d = count($p) >= 2 ? implode('.', array_slice($p, -2)) : $first;
    $dom_lin[$d] = $dom_lin[$d] ?? $cn;   // first lineage in a domain wins
}
foreach (vhost_list() as $v) $add_name($v['hostname']);
$add_name($gate_fqdn);
ksort($dom_names);

page_head('TLS / certbot');
?>
<h1>TLS / certbot</h1>

<?php if ($jid): $st = job_status($jid); ?>
<div class="card">
<h2>Job <?= esc($jid) ?> » <?= esc($st) ?></h2>
<pre><?= esc(job_log($jid) ?: '(no output yet)') ?></pre>
<?php if ($st === 'queued' || $st === 'running'): ?>
<meta http-equiv="refresh" content="3">
<p class="hint">refreshing…</p>
<?php endif; ?>
</div>
<?php endif; ?>

<?php
// Save card is only offered for the domain set whose dry run just passed —
// queued/running shows a waiting message instead, failure clears the pairing.
$testT = $_SESSION['cb_tested'] ?? null;
$testState = $testT ? job_status($testT['jid']) : null;
if ($testT && $testState !== 'done' && !in_array($testState, ['queued', 'running'], true)) {
    unset($_SESSION['cb_tested']); $testT = null;
}
if ($testT && $testState === 'done'): ?>
<div class="card">
<h2>Dry run passed</h2>
<p class="hint">The ACME challenge succeeded for
<code><?= esc($testT['domains']) ?></code>. Save issues the real certificate
and applies it to every vhost it can cover (best effort — vhosts without a
matching name are left alone).</p>
<form method="post" data-apply>
<?= csrf_field() ?>
<div><button type="submit" name="save" value="1">Save — issue &amp; apply</button></div>
</form>
</div>
<?php elseif ($testT): ?>
<div class="card">
<h2>Dry run in progress</h2>
<p class="hint">Testing <code><?= esc($testT['domains']) ?></code> — waiting for
results. The save option appears here if the dry run passes.</p>
</div>
<?php endif; ?>

<div class="card">
<h2>Issue a certificate</h2>
<p class="warn"><strong>Start with HTTP vhosts before working on TLS.</strong>
Create a vhost for each name on the <a href="vhosts.php">HTTP vhosts</a> page
first — the Lineage dropdown then bundles every known name under each domain
(portal included) into one common cert and auto-fills the FQDN field.</p>
<form method="post" data-apply>
<?= csrf_field() ?>
<div style="display:grid;grid-template-columns:1fr 2fr;gap:.75rem">
<div><?php label('Lineage','Each domain bundles every known name — portal, vhosts, existing lineage names — into one common cert. The Access Portal can also be issued alone, or "New / custom" lets you type names by hand.') ?>
<select id="lineage" name="lineage_sel">
<option value="" selected disabled>choose…</option>
<?php if ($gate_fqdn !== ''): ?><optgroup label="Access Portal">
<option value="portal" data-doms="<?= esc($gate_fqdn) ?>"><?= esc($gate_fqdn) ?> (portal only)</option>
</optgroup><?php endif; ?>
<?php if ($dom_names): ?><optgroup label="Certificates by domain">
<?php foreach ($dom_names as $dom => $ns):
    $names = implode(',', array_keys($ns));
    $lin = $dom_lin[$dom] ?? '';
    $label = "$dom — " . count($ns) . ' name' . (count($ns) > 1 ? 's' : '')
           . ($lin !== '' ? " (grows $lin)" : '');
?>
<option value="d:<?= esc($dom) ?>" data-doms="<?= esc($names) ?>"
  <?= $lin !== '' ? 'data-lin="' . esc($lin) . '"' : '' ?>><?= esc($label) ?></option>
<?php endforeach; ?></optgroup><?php endif; ?>
<option value="__custom">New / custom FQDN…</option>
</select></div>
<div><?php label('FQDN(s) — comma-separated','The public names you want certs for. Each needs a Cloudflare-proxied DNS record pointing at this host, with port 80 forwarded on your router. Pick a lineage to auto-fill, then edit freely.') ?>
<input type="text" name="domains" id="domains" disabled></div>
</div>
<script>
var lin = document.getElementById('lineage'),
    dom = document.getElementById('domains');
lin.addEventListener('change', function(){
  dom.disabled = false;
  var opt = lin.options[lin.selectedIndex];
  if (lin.value === '__custom') { dom.focus(); }
  else if (opt.dataset.doms) { dom.value = opt.dataset.doms; }
});
</script>
<?php label('Email (blank = register without email)','Let\'s Encrypt only uses this for expiry warnings. Fine to leave blank.') ?>
<input type="text" name="email" placeholder="you@example.com">
<p class="hint">Test runs a full ACME dry run — it proves the challenge path
end-to-end without issuing anything. If it passes, the save button appears;
the real cert is then issued and applied to matching vhosts automatically.</p>
<div><button type="submit" name="test" value="1">Test — dry run</button></div>
</form>
</div>

<div class="card">
<h2>Existing certs</h2>
<p class="hint">Certs live in <code>/config/letsencrypt/live/</code> and renew
themselves on the Cron schedule. The buttons here renew one immediately
(a no-op unless it is due, or <em>--force-renewal</em> is used above).
A cert covering several names (SAN) works for all of them.</p>
<?php
if (!$live): ?>
<p class="hint">(none)</p>
<?php else: ?>
<table>
<tr><th>lineage</th><th>covers</th><th>expires</th><th></th></tr>
<?php foreach ($live as $d):
    $cn = basename($d);
    $names = cert_names($d);
    $exp = 'unknown'; $warn = false;
    $pem = @file_get_contents("$d/cert.pem");
    if ($pem !== false && ($x = openssl_x509_parse($pem))) {
        $t = $x['validTo_time_t'] ?? 0;
        $days = (int)floor(($t - time()) / 86400);
        $exp = date('Y-m-d', $t) . " ({$days}d)";
        $warn = $days < 30;
    }
    // Dependents of this lineage — vhost SSLCertificateFile paths plus the
    // gate cert symlinks. All revert to the self-signed admin pair after
    // delete; the confirm just makes that visible beforehand.
    $re = '/SSLCertificateFile\s+\S*\/live\/' . preg_quote($cn, '/') . '\//';
    $deps = [];
    foreach (glob(CONFIG_DIR . '/vhosts/*.conf') ?: [] as $vf) {
        if (preg_match($re, (string)@file_get_contents($vf))) $deps[] = basename($vf, '.conf');
    }
    if (preg_match($re, (string)@readlink(CONFIG_DIR . '/certs/gate.crt'))) $deps[] = 'Access Portal cert';
    $delmsg = "Remove lineage $cn? Its cert files are deleted and renewals stop.";
    if ($deps) $delmsg .= ' Currently used by ' . implode(', ', $deps)
        . ' — those revert to the self-signed cert until a new cert covers them.';
?>
<tr>
  <td><code><?= esc($cn) ?></code></td>
  <td><?php if (count($names) <= 1): ?>
    <code><?= esc($names[0] ?? '—') ?></code>
  <?php else: ?>
    <details><summary><code><?= esc($names[0]) ?></code> +<?= count($names) - 1 ?></summary>
    <?php foreach (array_slice($names, 1) as $n): ?><code><?= esc($n) ?></code> <?php endforeach; ?>
    </details>
  <?php endif; ?></td>
  <td><?= $warn ? '<span style="color:#fbbf24">' . esc($exp) . '</span>' : esc($exp) ?></td>
  <td><form method="post" data-apply style="display:inline"><?= csrf_field() ?>
    <button class="secondary" name="renew_cert" value="<?= esc($cn) ?>">renew</button>
    <button class="secondary" name="delete_cert" value="<?= esc($cn) ?>"
      onclick="return confirm('<?= esc($delmsg) ?>')">remove</button>
  </form></td>
</tr>
<?php endforeach; ?>
</table>
<form method="post" data-apply style="margin-top:.75rem"><?= csrf_field() ?>
<button class="secondary" name="renew_all" value="1">renew all due lineages</button>
</form>
<?php endif; ?>
</div>
<?php page_foot(); ?>
