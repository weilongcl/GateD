<?php
// portal_wan_cron_sync() tests — run INSIDE the container:
//   php /tmp/test_portal_wan_cron.php
include '/var/www/gate-admin/lib.php';
$fail = 0;
function check(string $name, bool $ok): void {
    global $fail;
    echo ($ok ? "PASS  " : "FAIL  ") . $name . "\n";
    if (!$ok) $fail++;
}

$base = "@reboot /usr/local/sbin/setup-whitelist-firewall.sh\n"
      . "5 5 * * 0 /usr/local/sbin/whitelist-maint-mode.sh start; certbot renew --quiet; /usr/local/sbin/whitelist-maint-mode.sh end\n"
      . "15 5 * * 0 /usr/local/sbin/update-cdn-whitelist.sh\n"
      . "7 * * * * /usr/local/sbin/ddns-update.sh\n";

// disable → the CDN line gets the marker comment, everything else untouched
$off = portal_wan_cron_sync($base, false);
check('disable comments cdn line', str_contains($off, '# [portal-wan:off') && str_contains($off, 'update-cdn-whitelist.sh'));
check('disable leaves other lines live', str_contains($off, "\ncertbot renew --quiet") || str_contains($off, 'certbot renew --quiet'));
check('disabled line still parses as comment', preg_match('/^# \[portal-wan:off[^\]]*\] 15 5 \* \* 0/m', $off) === 1);

// disable → enable round trip restores a live line
$on = portal_wan_cron_sync($off, true);
check('enable uncomments cdn line', preg_match('/^15 5 \* \* 0 .*update-cdn-whitelist\.sh$/m', $on) === 1);

// missing cdn line gets added (commented when off)
$noCdn = "@reboot /usr/local/sbin/setup-whitelist-firewall.sh\n";
$off2 = portal_wan_cron_sync($noCdn, false);
check('absent line added commented', str_contains($off2, 'portal-wan:off') && str_contains($off2, 'update-cdn-whitelist.sh'));
$on2 = portal_wan_cron_sync($noCdn, true);
check('absent line added live', preg_match('/^15 5 \* \* 0 .*update-cdn-whitelist\.sh$/m', $on2) === 1);

echo $fail ? "WAN-CRON FAILURES: $fail\n" : "WAN-CRON OK\n";
exit($fail ? 1 : 0);
