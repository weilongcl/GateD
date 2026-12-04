<?php
// Portal get_client_ip() tests — run INSIDE the container:
//   php /tmp/test_portal_ip.php <provider>
// The runner creates an htpasswd user __stub / StubPass123! first and
// sets CDN_PROVIDER in the conf before each invocation.
error_reporting(0);
$_SERVER['REQUEST_METHOD'] = 'GET';
$_SERVER['PHP_AUTH_USER'] = '__stub';
$_SERVER['PHP_AUTH_PW'] = 'StubPass123!';
$PEER = '172.19.0.2';
$_SERVER['REMOTE_ADDR'] = $PEER;
ob_start(); include '/var/www/gated/index.php'; ob_end_clean();

$prov = $argv[1] ?? 'cloudflare';
$fail = 0;
function check(string $name, $want, $got): void {
    global $fail;
    if ($want === $got) { echo "PASS  $name\n"; }
    else { $fail++; echo "FAIL  $name — want " . var_export($want, true) . ", got " . var_export($got, true) . "\n"; }
}

$RANGE_FILE = '/config/cdn-ranges.txt';
$origRanges = (string)file_get_contents($RANGE_FILE);
// the generated file may lack a trailing newline — appends need their own
if ($origRanges !== '' && !str_ends_with($origRanges, "\n")) $origRanges .= "\n";

// === peer IS a CDN edge IP → provider real-IP header is trusted ===
file_put_contents($RANGE_FILE, $origRanges . "$PEER/32\n");

$_SERVER['HTTP_CF_CONNECTING_IP']          = '203.0.113.10';
$_SERVER['HTTP_CLOUDFRONT_VIEWER_ADDRESS'] = '203.0.113.11:443';
$_SERVER['HTTP_X_REAL_IP']                 = '203.0.113.12';
$_SERVER['HTTP_X_FORWARDED_FOR']           = '203.0.113.13, 10.0.0.8';

$want = match($prov) {
    'cloudflare' => '203.0.113.10',
    'cloudfront' => '203.0.113.11',
    'gcore'      => '203.0.113.12',
    default      => '203.0.113.10',
};
check("$prov edge: primary header wins", $want, get_client_ip());

// primary header absent while peer IS edge → falls back to the peer
unset($_SERVER['HTTP_CF_CONNECTING_IP'],
      $_SERVER['HTTP_CLOUDFRONT_VIEWER_ADDRESS'],
      $_SERVER['HTTP_X_REAL_IP']);
check("$prov edge: header absent falls back to peer", $PEER, get_client_ip());

// CloudFront viewer-address bracketed-v6 form
if ($prov === 'cloudfront') {
    $_SERVER['HTTP_CLOUDFRONT_VIEWER_ADDRESS'] = '[2001:db8::7]:443';
    check('cloudfront edge: [v6]:port stripped', '2001:db8::7', get_client_ip());
    unset($_SERVER['HTTP_CLOUDFRONT_VIEWER_ADDRESS']);
}

// === peer is NOT an edge IP → all client headers ignored (spoof fix) ===
file_put_contents($RANGE_FILE, $origRanges);
$_SERVER['HTTP_CF_CONNECTING_IP']          = '203.0.113.10';
$_SERVER['HTTP_CLOUDFRONT_VIEWER_ADDRESS'] = '203.0.113.11:443';
$_SERVER['HTTP_X_REAL_IP']                 = '203.0.113.12';
$_SERVER['HTTP_X_FORWARDED_FOR']           = '203.0.113.13, 10.0.0.8';
check("$prov direct: spoofed headers ignored", $PEER, get_client_ip());

// no headers at all → still REMOTE_ADDR
unset($_SERVER['HTTP_CF_CONNECTING_IP'],
      $_SERVER['HTTP_CLOUDFRONT_VIEWER_ADDRESS'],
      $_SERVER['HTTP_X_REAL_IP'],
      $_SERVER['HTTP_X_FORWARDED_FOR']);
check("$prov direct: REMOTE_ADDR", $PEER, get_client_ip());

file_put_contents($RANGE_FILE, $origRanges);
echo $fail ? "PORTAL-IP FAILURES: $fail\n" : "PORTAL-IP OK\n";
exit($fail ? 1 : 0);
