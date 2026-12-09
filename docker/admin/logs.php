<?php
require __DIR__ . '/lib.php';
require_login();

$files = [];
foreach (array_merge(glob(LOGS_DIR . '/*.log') ?: [],
                      glob(LOGS_DIR . '/audit/*.log') ?: []) as $f) {
    $files[basename($f)] = $f;
}
ksort($files);

// Download — same basename whitelist as the viewer; streamed, never staged.
$dl = $_GET['dl'] ?? '';
if ($dl !== '') {
    if (!isset($files[$dl])) { http_response_code(404); exit('no such log'); }
    $path = $files[$dl];
    header('Content-Type: text/plain; charset=utf-8');
    header('Content-Disposition: attachment; filename="' . $dl . '"');
    header('Content-Length: ' . filesize($path));
    readfile($path);
    exit;
}

$sel = $_GET['f'] ?? '';
$content = '';
if ($sel && isset($files[$sel])) {
    // tail -n 300
    $lines = file($files[$sel]) ?: [];
    $content = implode('', array_slice($lines, -300));
}

page_head('Logs');
?>
<h1>Logs</h1>

<div class="card">
<p class="warn"><strong>Live logs only.</strong> Each keeps a ~500-line tail
across the weekly rotation, so anything older has already rolled off. Rotated
copies (<code>name.log.1</code>, <code>name.log.2.gz</code>, …) are not listed
here; check <code>/config/logs/</code> on the host for history.</p>
<?php if (!$files): ?><p class="hint">No log files yet.</p><?php else: ?>
<table><tr><th>file</th><th>size</th><th>modified</th><th></th></tr>
<?php foreach ($files as $name => $path): ?>
<tr>
  <td><a style="color:#93c5fd" href="logs.php?f=<?= urlencode($name) ?>"><?= esc($name) ?></a></td>
  <td><?= filesize($path) ?> B</td>
  <td><?= date('Y-m-d H:i:s', filemtime($path)) ?></td>
  <td style="text-align:right"><a href="logs.php?dl=<?= urlencode($name) ?>"
    title="Download <?= esc($name) ?>" style="color:#93c5fd;text-decoration:none"><svg width="15" height="15" viewBox="0 0 24 24" fill="none" aria-hidden="true" style="vertical-align:-2px"><path d="M12 3v12m0 0 4.5-4.5M12 15l-4.5-4.5M4 19.5h16" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/></svg></a></td>
</tr>
<?php endforeach; ?>
</table>
<?php endif; ?>
</div>

<?php if ($sel && isset($files[$sel])): ?>
<div class="card">
<h2><?= esc($sel) ?> » last 300 lines</h2>
<pre><?= esc($content ?: '(empty)') ?></pre>
</div>
<?php endif; ?>
<?php page_foot(); ?>
