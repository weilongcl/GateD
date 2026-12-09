<?php
require __DIR__ . '/lib.php';
require_login();

$DOWS = ['Sunday','Monday','Tuesday','Wednesday','Thursday','Friday','Saturday'];

// Managed jobs: each has a crontab line this UI owns (matched by a stable
// substring), a fixed command, and a default schedule. Everything else in
// the crontab (incl. @reboot) is preserved verbatim and shown read-only.
$JOBS = [
    'renewal' => [
        'label'   => 'Certificate renewal',
        'match'   => 'certbot renew',
        'cmd'     => '/usr/local/sbin/whitelist-maint-mode.sh start; certbot renew --quiet; /usr/local/sbin/whitelist-maint-mode.sh end',
        'default' => '5 5 * * 0',
        'desc'    => 'Renews <strong>Let&#39;s Encrypt certificates</strong> before they expire. During a renewal GateD briefly opens HTTP-01 to Let&#39;s Encrypt, then locks back down. Weekly is the default and usually enough — certbot itself skips runs when nothing is due.',
    ],
    'cdn' => [
        'label'   => 'CDN edge refresh',
        'match'   => 'update-cdn-whitelist.sh',
        'cmd'     => '/usr/local/sbin/update-cdn-whitelist.sh',
        'default' => '15 5 * * 0',
        'desc'    => 'Refreshes the <strong>CDN edge IP ranges</strong> allowed to reach the Access Portal (per the provider in Settings). This line is commented out automatically while the portal is not exposed to the internet — the Settings toggle manages it.',
    ],
    'ddns' => [
        'label'   => 'DDNS check',
        'match'   => 'ddns-update.sh',
        'cmd'     => '/usr/local/sbin/ddns-update.sh',
        'default' => '7 * * * *',
        'desc'    => 'Detects the public IPv4 and updates the DDNS provider configured on the Dynamic DNS page when it changes. The check is cheap; the API call only happens on an actual change. Hourly is a good default — providers dislike frequent polling. This line is commented out automatically while DDNS is disabled — the Dynamic DNS toggle manages it.',
    ],
    'rotate' => [
        'label'   => 'Log rotation',
        'match'   => 'logrotate',
        'cmd'     => '/usr/sbin/logrotate /etc/logrotate.d/gated',
        'default' => '27 3 * * 0',
        'desc'    => 'Rotates every <code>*.log</code> under <code>/config/logs/</code> — Apache, forwards, auth, DDNS. Weekly is a good default; any single file past 50MB rotates early. Total log volume is capped by the quota job below, not by a day count.',
    ],
    'guard' => [
        'label'   => 'Log quota',
        'match'   => 'log-guard',
        'cmd'     => '/usr/local/sbin/log-guard.sh',
        'default' => '32 * * * *',
        'desc'    => 'Hard cap on total size under <code>/config/logs/</code> — journald-style vacuum. Rotates oversized live files early, then deletes the oldest rotated archives; if live logs alone exceed the cap, the largest keep only their tail. Hourly is a good default — timed just after the rotation slot so on rotation day it vacuums the fresh archives. The cap is 500MB regardless of schedule.',
    ],
    'security' => [
        'label'   => 'Security updates',
        'match'   => 'security-update.sh',
        'cmd'     => '/usr/local/sbin/security-update.sh',
        'default' => '40 4 * * 3',
        'desc'    => 'Applies <strong>Debian security-repo updates only</strong> — backported fixes (e.g. <code>2.4.71+deb12uN</code>), never version-branch jumps, so apache/socat/iptables can&#39;t break on a feature change. Certbot is untouched (pinned in the image). Logs to <code>security.log</code>, reloads Apache afterwards. Weekly is a good default.',
    ],
    'relink' => [
        'label'   => 'Cert relink sweep',
        'match'   => 'cert-relink.sh',
        'cmd'     => '/usr/local/sbin/cert-relink.sh',
        'default' => '35 5 * * *',
        'desc'    => 'Re-points the Access Portal and every vhost at the cert that covers their name — fallback, stale and hand-edited cert paths all converge; dangling links drop to the self-signed pair. Issuances already trigger it; the daily sweep is the safety net for paths that miss. Daily is a good default.',
    ],
];

// "Run now" — each card's on-demand execution goes through the job queue.
// renewal uses the real certbot job type (maintenance mode included); the
// rest run via the cron-run allowlist in gate-admin.
$RUNNOW = [
    'renewal'  => ['certbot',  ['renew', '--non-interactive']],
    'cdn'      => ['cron-run', ['update-cdn-whitelist.sh']],
    'ddns'     => ['cron-run', ['ddns-update.sh']],
    'rotate'   => ['cron-run', ['logrotate']],
    'guard'    => ['cron-run', ['log-guard.sh']],
    'security' => ['cron-run', ['security-update.sh']],
    'relink'   => ['cron-run', ['cert-relink.sh']],
];

$jid = $_GET['job'] ?? '';
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['run_now'], $JOBS[$_POST['run_now']])) {
    csrf_check();
    [$jt, $ja] = $RUNNOW[$_POST['run_now']];
    $jid = job_start($jt, $ja);
    header("Location: cron.php?job=$jid");
    exit;
}

[$rc, $crontab] = admin_run(['cron-get']);
$lines = array_values(array_filter(explode("\n", $crontab), fn($l) => trim($l) !== ''));

// Split the crontab into managed lines (current sched per job) and
// everything else.
$scheds = []; $other = []; $jobPrefix = [];
foreach ($JOBS as $key => $j) {
    $scheds[$key]    = preg_split('/\s+/', $j['default']);
    $jobPrefix[$key] = '';
}
foreach ($lines as $l) {
    $hit = false;
    foreach ($JOBS as $key => $j) {
        if (!str_contains($l, $j['match'])) continue;
        // A managed line may be commented out (e.g. the CDN refresh while the
        // portal is LAN-only). Capture the comment prefix verbatim so a later
        // schedule save re-emits the line in the same disabled state.
        if (preg_match('/^\s*(#\s*(?:\[[^\]]*\]\s*)?)\s*(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+/', $l, $m)) {
            $jobPrefix[$key] = rtrim($m[1]);
            $scheds[$key]    = [$m[2], $m[3], $m[4], $m[5], $m[6]];
        } elseif (preg_match('/^\s*(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+/', $l, $m)) {
            $scheds[$key] = [$m[1], $m[2], $m[3], $m[4], $m[5]];
        }
        $hit = true;
        break;
    }
    if (!$hit) $other[] = $l;
}

function sched_freq(array $s): string {
    [$mn, $h, $dom, $mo, $dow] = $s;
    if ($mn !== '*' && $h === '*') return 'hourly';
    return $dow !== '*' ? 'weekly' : 'daily';
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    csrf_check();
    $job = $_POST['job'] ?? '';
    $freq = $_POST['freq'] ?? '';
    $min  = $_POST['minute'] ?? '5';
    $hour = $_POST['hour'] ?? '5';
    $dow  = $_POST['dow'] ?? '0';
    $valid = isset($JOBS[$job]) && preg_match('/^\d{1,2}$/', $min) && $min >= 0 && $min <= 59;
    if ($freq !== 'hourly') {
        $valid = $valid && preg_match('/^\d{1,2}$/', $hour) && $hour >= 0 && $hour <= 23;
    }
    if ($freq === 'weekly') {
        $valid = $valid && preg_match('/^[0-6]$/', $dow);
    }
    if (!$valid || !in_array($freq, ['hourly','daily','weekly'], true)) {
        flash('invalid schedule', false);
    } else {
        $sched = match ($freq) {
            'hourly' => "$min * * * *",
            'daily'  => "$min $hour * * *",
            'weekly' => "$min $hour * * $dow",
        };
        $out_lines = $other;
        foreach ($JOBS as $key => $j) {
            $s = $key === $job ? $sched : implode(' ', $scheds[$key]);
            // A commented-out managed line keeps its comment prefix through
            // schedule saves — disabled stays disabled until Settings says so.
            $out_lines[] = ($jobPrefix[$key] !== '' ? $jobPrefix[$key] . ' ' : '') . "$s {$j['cmd']}";
        }
        $new = implode("\n", $out_lines) . "\n";
        file_put_contents(STAGE_DIR . '/crontab.new', $new);
        [$rc2, $out] = admin_run(['cron-set', STAGE_DIR . '/crontab.new']);
        flash_apply($out, $rc2 === 0, false);
        if ($rc2 === 0) {
            $scheds[$job] = preg_split('/\s+/', $sched);
            // re-pull so the read-only view shows the installed crontab now
            [, $crontab] = admin_run(['cron-get']);
        }
    }
    header('Location: cron.php'); exit;
}

page_head('Cron');
?>
<h1>Cron</h1>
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
<?php foreach ($JOBS as $key => $j):
    [$cMin, $cHour, $cDom, $cMon, $cDow] = $scheds[$key];
    $freq = (($_POST['job'] ?? '') === $key && isset($_POST['freq']))
          ? $_POST['freq'] : sched_freq($scheds[$key]);
?>
<div class="card">
<h2><?= esc($j['label']) ?></h2>
<?php if ($jobPrefix[$key] !== ''): ?>
<p class="warn">This job is currently <strong>commented out in the crontab</strong>
(<?= esc($jobPrefix[$key]) ?>). Saving a new schedule keeps it disabled —
it is re-enabled via the Access Portal exposure setting.</p>
<?php endif; ?>
<p class="hint"><?= $j['desc'] ?></p>
<form method="post" data-apply>
<?= csrf_field() ?>
<input type="hidden" name="job" value="<?= $key ?>">
<div style="display:grid;grid-template-columns:repeat(4,1fr);gap:.75rem">
<div><?php label('Frequency','How often this job runs.') ?>
<select name="freq" id="freq_<?= $key ?>">
<?php foreach (['weekly'=>'Weekly','daily'=>'Daily','hourly'=>'Hourly'] as $v=>$l): ?>
<option value="<?= $v ?>" <?= $freq === $v ? 'selected' : '' ?>><?= $l ?></option>
<?php endforeach; ?>
</select></div>
<div id="dowBox_<?= $key ?>"><?php label('Day of week','Which day the weekly run happens.') ?>
<select name="dow">
<?php foreach ($DOWS as $i=>$d): ?>
<option value="<?= $i ?>" <?= (string)$cDow === (string)$i ? 'selected' : '' ?>><?= $d ?></option>
<?php endforeach; ?>
</select></div>
<div id="hourBox_<?= $key ?>"><?php label('Hour (0-23)','Hour of day, in the container&#39;s timezone (UTC unless you set TZ in compose).') ?>
<input type="number" name="hour" min="0" max="23" value="<?= esc($cHour === '*' ? '5' : $cHour) ?>"></div>
<div><?php label('Minute (0-59)','Minute past the hour; the only time field hourly runs use.') ?>
<input type="number" name="minute" min="0" max="59" value="<?= esc($cMin === '*' ? '5' : $cMin) ?>"></div>
</div>
<script>
(function(){
  var k = '<?= $key ?>';
  var f = document.getElementById('freq_' + k);
  function sync(){
    document.getElementById('dowBox_' + k).style.display  = f.value === 'weekly' ? '' : 'none';
    document.getElementById('hourBox_' + k).style.display = f.value === 'hourly' ? 'none' : '';
  }
  f.addEventListener('change', sync); sync();
})();
</script>
<div><button type="submit" name="save" value="1">Save schedule</button>
<button class="secondary" type="submit" name="run_now" value="<?= $key ?>">Run now</button></div>
</form>
</div>
<?php endforeach; ?>

<div class="card">
<h2>Current crontab (read-only)</h2>
<p class="hint">What is actually scheduled right now. Saving a schedule above
rewrites that job's line; everything else, including the
<code>@reboot</code> firewall rebuild, is left alone.</p>
<pre><?= esc($crontab ?: '# (empty crontab)') ?></pre>
</div>
<?php page_foot(); ?>
