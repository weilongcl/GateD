<?php
require __DIR__ . '/lib.php';
require_login();

// Spec download — served before any HTML so headers can claim attachment.
if (($_GET['spec'] ?? '') === '1') {
    header('Content-Type: application/json');
    header('Content-Disposition: attachment; filename="gated-api-spec.json"');
    echo json_encode(gate_api_spec(), JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n";
    exit;
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    csrf_check();
    if (isset($_POST['gen'])) {
        [$rc, $out] = admin_run(['api-key-gen']);
        if ($rc === 0 && preg_match('/^[0-9a-f]{32,}$/', trim($out))) {
            // Shown exactly once via the modal below — never re-displayed.
            $_SESSION['api_key_once'] = trim($out);
        } else {
            flash('key generation failed: ' . $out, false);
        }
    } elseif (isset($_POST['del'])) {
        [$rc, $out] = admin_run(['api-key-del']);
        flash_apply($out, $rc === 0);
    }
    header('Location: api.php'); exit;
}

[$rcs, $status] = admin_run(['api-key-status']);
$hasKey = trim($status) === 'exists';
$newKey = $_SESSION['api_key_once'] ?? null;
unset($_SESSION['api_key_once']);

page_head('API');
?>
<h1>API</h1>

<div class="card">
<h2>Master API key</h2>
<p class="hint">One key unlocks the Access Portal's API for scripts — view, add,
and remove whitelist entries without a browser. Exactly one key can exist;
delete it before generating a replacement. It is stored only as a SHA-256
hash and shown <strong>once</strong> at creation.</p>
<?php if ($hasKey): ?>
<p class="hint">An API key exists. Endpoints reject everything else.</p>
<form method="post" data-apply>
<?= csrf_field() ?>
<div><button type="submit" name="del" value="1" class="danger">Delete API key</button></div>
</form>
<?php else: ?>
<form method="post" data-apply>
<?= csrf_field() ?>
<div><button type="submit" name="gen" value="1">Generate API key</button></div>
</form>
<?php endif; ?>
</div>

<div class="card">
<h2>Endpoints</h2>
<p class="hint">The API lives alongside this admin UI at
<code><a href="https://<?= esc($_SERVER['SERVER_ADDR'] ?? 'gate-host') ?>:54321/api/" target="_blank" rel="noopener">https://&lt;host-or-LAN-IP&gt;:54321/api/</a></code>
— authenticate with <code>Authorization: Bearer &lt;key&gt;</code>
(or <code>X-Api-Key</code>, or basic-auth).</p>
<p class="warn"><strong>Local-only by design.</strong> The API refuses any
request that arrives through the CDN proxy — it is deliberately not part of
the Access Portal's public surface. Keep it to direct connections
(LAN or a whitelisted WAN address). Advanced users could expose it
further, but it is not recommended.</p>
<table>
<tr><th>Method</th><th>Call</th><th>What it does</th></tr>
<tr><td>GET/POST</td><td><code>/api/?action=list</code></td><td>Current whitelist entries</td></tr>
<tr><td>GET/POST</td><td><code>/api/?action=add&amp;ip=…&amp;duration=…</code></td><td>Whitelist an IP (1h, 12h, 24h, 2w, 1m, 6m, permanent)</td></tr>
<tr><td>GET/POST</td><td><code>/api/?action=remove&amp;ip=…</code></td><td>Remove a whitelist entry</td></tr>
</table>
<p class="hint">Dedupe on exact IP match: a timed entry is replaced by the
newest request; an existing non-timed entry makes the add a no-op success.</p>
<p class="hint">Example:
<code>curl -sk -H "Authorization: Bearer KEY" "https://192.168.1.5:54321/api/?action=add&amp;ip=203.0.113.9&amp;duration=12h"</code></p>
<div><a class="button" href="api.php?spec=1">Download API spec (JSON)</a></div>
</div>

<?php if ($newKey): ?>
<div id="keyModal" style="position:fixed;inset:0;background:rgba(0,0,0,.6);display:flex;align-items:center;justify-content:center;z-index:50">
  <div class="card" style="max-width:520px;width:90%">
    <h2>Your new API key — shown once</h2>
    <p class="warn"><strong>Copy it now.</strong> It is stored only as a hash
    and can never be displayed again — losing it means deleting and
    regenerating.</p>
    <pre style="user-select:all;word-break:break-all;white-space:pre-wrap"><?= esc($newKey) ?></pre>
    <button type="button" onclick="document.getElementById('keyModal').remove()">I have copied it — close</button>
  </div>
</div>
<?php endif; ?>

<?php page_foot(); ?>
