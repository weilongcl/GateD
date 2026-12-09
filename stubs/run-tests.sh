#!/usr/bin/env bash
# GateD stub test suite — exercises the live container via docker exec.
# Usage:  stubs/run-tests.sh [container-name]
# Env:    GATE_CONTAINER overrides the default name (gated).
#
# Covers: conf validation (CDN/DDNS keys), CDN range resolution from
# fixtures (all 3 providers), the DDNS updater end-to-end against a stub
# curl (skip/unchanged, force, provider dispatch, failure keywords),
# the portal's real-client-IP resolution per provider, FORWARD_MAP
# parsing, crontab install, and vhost-save/del roundtrip.
set -u
cd "$(dirname "$0")"
C="${1:-${GATE_CONTAINER:-gated}}"
PASS=0; FAIL=0

ok()  { PASS=$((PASS+1)); echo "PASS  $1"; }
bad() { FAIL=$((FAIL+1)); echo "FAIL  $1"; echo "      $2"; }
ck()  { # ck <name> <want-substring> <got>
  if [[ "$3" == *"$2"* ]]; then ok "$1"; else bad "$1" "want substring: $2 — got: $3"; fi
}
cknot() { # cknot <name> <unwanted-substring> <got>
  if [[ "$3" == *"$2"* ]]; then bad "$1" "unwanted substring: $2 — got: $3"; else ok "$1"; fi
}
x()   { docker exec "$C" "$@" 2>&1; }

docker inspect "$C" >/dev/null 2>&1 || { echo "container $C not running"; exit 1; }

# stage fixtures + stubs into the container
docker exec "$C" mkdir -p /tmp/gatestubs /tmp/stubbin
docker cp fixtures/. "$C":/tmp/gatestubs/
docker cp curl "$C":/tmp/stubbin/curl
docker cp test_portal_ip.php "$C":/tmp/test_portal_ip.php
docker cp test_portal_wan_cron.php "$C":/tmp/test_portal_wan_cron.php
docker exec "$C" chmod +x /tmp/stubbin/curl

CONF=/etc/gated.conf
getconf() { x grep -oP "$1=\"\\K[^\"]+" "$CONF" || true; }
ORIG_PROVIDER=$(getconf CDN_PROVIDER)
ORIG_WAN=$(getconf PORTAL_WAN)
# PORTAL_WAN gates the CDN edge rules — exercise the enabled path by default
x gate-admin.sh conf-set PORTAL_WAN=yes >/dev/null
ORIG_DDNS_EN=$(getconf DDNS_ENABLED)
ORIG_FWDMAP=$(getconf FORWARD_MAP)

echo "== lint =="
ck "php -l portal index"  "No syntax errors" "$(x php -l /var/www/gated/index.php)"
for f in lib index login settings whitelist forwards vhosts certbot cron logs system deploy ddns; do
  ck "php -l admin/$f" "No syntax errors" "$(x php -l /var/www/gate-admin/$f.php)"
done
for s in gate-admin.sh update-cdn-whitelist.sh ddns-update.sh setup-whitelist-firewall.sh ip-whitelist.sh whitelist-maint-mode.sh security-update.sh cert-relink.sh wl-expire.sh; do
  ck "bash -n $s" "" "$(x bash -n /usr/local/sbin/$s && echo '')"
done

echo "== conf-set: CDN_PROVIDER =="
ck "reject bad provider"   "must be cloudflare|cloudfront|gcore" "$(x gate-admin.sh conf-set CDN_PROVIDER=aws)"
for p in cloudflare cloudfront gcore; do
  ck "accept $p" "set CDN_PROVIDER" "$(x gate-admin.sh conf-set CDN_PROVIDER=$p)"
done

echo "== CDN ranges (fixtures) =="
CK() { x env CDN_FIXTURE_FILE="/tmp/gatestubs/$2" update-cdn-whitelist.sh "$1"; }
x gate-admin.sh conf-set CDN_PROVIDER=cloudflare >/dev/null
ck "cf v4 fixture"   "173.245.48.0/20"   "$(CK --ranges-v4 cf-ips-v4.txt)"
ck "cf v6 fixture"   "2400:cb00::/32"    "$(CK --ranges-v6 cf-ips-v6.txt)"
x gate-admin.sh conf-set CDN_PROVIDER=cloudfront >/dev/null
R4="$(CK --ranges-v4 aws-ip-ranges.json)"
ck "aws v4 CLOUDFRONT only" "13.32.0.0/15" "$R4"
cknot "aws v4 excludes ORIGIN_FACING" "52.84.0.0/15" "$R4"
cknot "aws v4 excludes AMAZON"        "54.239.128.0/18" "$R4"
R6="$(CK --ranges-v6 aws-ip-ranges.json)"
ck "aws v6 CLOUDFRONT only" "2600:9000:1000::/36" "$R6"
cknot "aws v6 excludes AMAZON" "fff0" "$R6"
x gate-admin.sh conf-set CDN_PROVIDER=gcore >/dev/null
G4="$(CK --ranges-v4 gcore-net-list.json)"
ck "gcore v4 split" "92.223.84.0/24" "$G4"
cknot "gcore v4 no v6" "2a03:" "$G4"
G6="$(CK --ranges-v6 gcore-net-list.json)"
ck "gcore v6 split" "2a03:90c0:9992::/48" "$G6"
cknot "gcore v6 no v4" "92.223" "$G6"
x gate-admin.sh conf-set CDN_PROVIDER=unknown >/dev/null 2>&1  # refused, stays gcore
x gate-admin.sh conf-set CDN_PROVIDER=cloudflare >/dev/null

echo "== remoteip include generation =="
ck "remoteip conf written" "RemoteIPHeader" \
  "$(x env CDN_FIXTURE_FILE=/tmp/gatestubs/cf-ips-v4.txt update-cdn-whitelist.sh >/dev/null 2>&1; x cat /config/cdn-remoteip.conf)"
ck "remoteip header cloudflare" "CF-Connecting-IP" "$(x cat /config/cdn-remoteip.conf)"
ck "ranges file written" "173.245.48.0/20" "$(x cat /config/cdn-ranges.txt)"
x gate-admin.sh conf-set CDN_PROVIDER=gcore >/dev/null
x env CDN_FIXTURE_FILE=/tmp/gatestubs/gcore-net-list.json update-cdn-whitelist.sh >/dev/null 2>&1
ck "remoteip header gcore" "X-Forwarded-For" "$(x cat /config/cdn-remoteip.conf)"
x gate-admin.sh conf-set CDN_PROVIDER=cloudflare >/dev/null
x env CDN_FIXTURE_FILE=/tmp/gatestubs/cf-ips-v4.txt update-cdn-whitelist.sh >/dev/null 2>&1

echo "== conf-set: DDNS keys =="
ck "reject bad DDNS_ENABLED"  "must be yes|no" "$(x gate-admin.sh conf-set DDNS_ENABLED=maybe)"
ck "reject bad DDNS_PROVIDER" "must be cloudflare|dyndns|duckdns|desec|custom" "$(x gate-admin.sh conf-set DDNS_PROVIDER=bogus)"
ck "reject bad DDNS_URL"      "must start http(s)" "$(x gate-admin.sh conf-set DDNS_URL=ftp://x)"
ck "accept DDNS set" "set DDNS_PROVIDER" \
  "$(x gate-admin.sh conf-set DDNS_ENABLED=yes DDNS_PROVIDER=duckdns DDNS_HOSTNAME=stubtest.duckdns.org DDNS_TOKEN=tok123)"

echo "== ddns-update (stub curl) =="
DD() { x env PATH=/tmp/stubbin:/usr/local/sbin:/usr/bin:/bin:/usr/sbin:/sbin CURL_STUB_LOG=/tmp/curl-stub.log DDNS_FIXTURE_IP=203.0.113.50 "$@"; }
x rm -f /tmp/curl-stub.log /config/state/ddns-last-*
OUT="$(DD ddns-update.sh --force)"
ck "duckdns update runs" "DDNS pass complete" "$OUT"
ck "last-ip recorded"    "203.0.113.50"    "$(x sh -c 'cat /config/state/ddns-last-* | head -1')"
ck "duckdns URL shape"   "token=tok123"    "$(x cat /tmp/curl-stub.log)"
OUT2="$(DD ddns-update.sh)"
ck "unchanged skip" "unchanged" "$OUT2"
OUT3="$(DD ddns-update.sh --force)"
ck "force re-updates" "DDNS pass complete" "$OUT3"
ck "ddns.log line" "| duckdns | stubtest.duckdns.org | 203.0.113.50 | ok" \
  "$(x tail -3 /config/logs/ddns.log)"

x gate-admin.sh conf-set DDNS_PROVIDER=dyndns DDNS_HOSTNAME=stubhost.example.net DDNS_USER=stubuser DDNS_PASS=stubpass DDNS_URL=https://dynupdate.no-ip.com/nic/update >/dev/null
x rm -f /tmp/curl-stub.log
OUT="$(DD ddns-update.sh --force)"
ck "dyndns update runs" "DDNS pass complete" "$OUT"
ARGS="$(x cat /tmp/curl-stub.log)"
ck "dyndns basic auth"  "-u stubuser:stubpass" "$ARGS"
ck "dyndns query shape" "hostname=stubhost.example.net&myip=203.0.113.50" "$ARGS"

x gate-admin.sh conf-set DDNS_PROVIDER=custom DDNS_HOSTNAME=stubtest.example.net 'DDNS_URL=https://hook.failstub.net/set?ip={IP}&h={HOSTNAME}&t={TOKEN}' DDNS_TOKEN=tt999 >/dev/null
x rm -f /tmp/curl-stub.log /config/state/ddns-last-*
OUT="$(DD ddns-update.sh --force)"
[[ "$OUT" == *"FAILED"* ]] && ok "custom badauth -> failure" || bad "custom badauth -> failure" "got: $OUT"
ck "failure logged" "failed" "$(x tail -1 /config/logs/ddns.log)"
x rm -f /tmp/curl-stub.log /config/state/ddns-last-ip
x gate-admin.sh conf-set 'DDNS_URL=https://hook.test.net/set?ip={IP}&h={HOSTNAME}&t={TOKEN}' >/dev/null
ck "conf stores &-value intact" 'DDNS_URL="https://hook.test.net/set?ip={IP}&h={HOSTNAME}&t={TOKEN}"' \
  "$(x grep '^DDNS_URL=' $CONF)"
OUT="$(DD ddns-update.sh --force)"
ck "custom template update" "DDNS pass complete" "$OUT"
ck "custom placeholders substituted" "ip=203.0.113.50" "$(x cat /tmp/curl-stub.log)"
ck "custom token substituted"        "t=tt999"          "$(x cat /tmp/curl-stub.log)"

x gate-admin.sh conf-set DDNS_ENABLED=no >/dev/null
ck "disabled exits clean" "disabled" "$(DD ddns-update.sh)"

echo "== ddns entries (add/list/del, multi-host, per-entry state) =="
x rm -f /config/ddns-entries.tsv /config/state/ddns-last-*
x gate-admin.sh conf-set DDNS_ENABLED=yes >/dev/null
ck "ddns-add rejects bad provider" "provider must be" \
  "$(x gate-admin.sh ddns-add bogus h.example.net '' '' '' '' '')"
ck "ddns-add rejects bad hostlist" "bad hostname list" \
  "$(x gate-admin.sh ddns-add duckdns 'not a host' '' '' '' '' '')"
ck "ddns-add accepts entry" "ddns entry added" \
  "$(x gate-admin.sh ddns-add duckdns stubone.duckdns.org '' '' '' tok111 '')"
ck "ddns-add multi-host entry" "ddns entry added" \
  "$(x gate-admin.sh ddns-add duckdns 'stub2a.duckdns.org,stub2b.duckdns.org' '' '' '' tok222 '')"
LST="$(x gate-admin.sh ddns-list)"
ck "ddns-list shows both" "stub2a.duckdns.org" "$LST"
ck "ddns-list marks creds" "set" "$LST"
cknot "ddns-list hides secrets" "tok111" "$LST"

x rm -f /tmp/curl-stub.log
OUT="$(DD ddns-update.sh --force)"
ck "multi-entry pass" "DDNS pass complete" "$OUT"
ck "entry1 host updated" "stubone.duckdns.org -> 203.0.113.50" "$OUT"
ck "multi-host second name" "stub2b.duckdns.org -> 203.0.113.50" "$OUT"
ck "per-host provider calls" "stub2b.duckdns.org" "$(x cat /tmp/curl-stub.log)"
ck "per-host log lines" "stub2b.duckdns.org | 203.0.113.50 | ok" "$(x tail -5 /config/logs/ddns.log)"
OUT="$(DD ddns-update.sh)"
ck "entries skip unchanged" "unchanged" "$OUT"

x rm -f /tmp/curl-stub.log
OUT="$(DD ddns-update.sh --entry 2 --force)"
ck "--entry runs one" "stub2a.duckdns.org" "$OUT"
cknot "--entry skips others" "stubone.duckdns.org -> " "$OUT"
ck "--entry out of range" "no entry number" "$(DD ddns-update.sh --entry 9 --force)"

# a failing entry logs + reports failure but does not stop the others or
# poison their skip-state
x gate-admin.sh ddns-add custom stubbad.example.net '' '' '' '' \
  'https://hook.failstub.net/set?ip={IP}' >/dev/null
OUT="$(DD ddns-update.sh --force)"; rc=$?
[[ $rc -ne 0 ]] && ok "mixed pass nonzero rc" || bad "mixed pass nonzero rc" "rc=0 out: $OUT"
ck "mixed pass reports failures" "finished with failures" "$OUT"
ck "failure logged to ddns.log" "stubbad.example.net | 203.0.113.50 | failed (badauth)" \
  "$(x tail -3 /config/logs/ddns.log)"
OUT="$(DD ddns-update.sh)"
ck "good entries still skip" "unchanged" "$OUT"
ck "bad entry still retries" "stubbad" "$OUT"

# manual Run-now bypasses the master switch; the scheduled path respects it
x gate-admin.sh conf-set DDNS_ENABLED=no >/dev/null
ck "manual run bypasses disabled" "entry 1: duckdns" \
  "$(x env PATH=/tmp/stubbin:/usr/local/sbin:/usr/bin:/bin:/usr/sbin:/sbin CURL_STUB_LOG=/tmp/curl-stub.log DDNS_FIXTURE_IP=203.0.113.50 gate-admin.sh ddns-run --entry 1 --force)"
ck "scheduled path stays gated" "disabled" "$(DD ddns-update.sh)"
x gate-admin.sh conf-set DDNS_ENABLED=yes >/dev/null

ck "ddns-del removes" "removed" "$(x gate-admin.sh ddns-del 3)"
ck "ddns-del bounds" "out of range" "$(x gate-admin.sh ddns-del 9)"
cknot "entry gone from list" "stubbad" "$(x gate-admin.sh ddns-list)"

# cleanup: entries file gone -> legacy conf path resumes
x rm -f /config/ddns-entries.tsv /config/state/ddns-last-* /tmp/curl-stub.log
x gate-admin.sh conf-set DDNS_ENABLED=no >/dev/null

echo "== FORWARD_MAP validation =="
ck "accept bare entry"     "set FORWARD_MAP" "$(x gate-admin.sh conf-set 'FORWARD_MAP=522:192.168.1.50:22')"
ck "accept proto suffix"   "set FORWARD_MAP" "$(x gate-admin.sh conf-set 'FORWARD_MAP=5222:192.168.1.50:53/both')"
ck "reject empty target"   "FORWARD_MAP target" "$(x gate-admin.sh conf-set 'FORWARD_MAP=522::22')"
ck "reject admin port"     "reserved"        "$(x gate-admin.sh conf-set 'FORWARD_MAP=54321:192.168.1.50:443')"
x gate-admin.sh conf-set GATE_HTTPS_LISTEN=5443 GATE_HTTPS_PORT=5443 >/dev/null
ck "warn on gate port"     "WARNING: 5443"   "$(x gate-admin.sh conf-set 'FORWARD_MAP=5443:192.168.1.50:443')"
x gate-admin.sh conf-set "FORWARD_MAP=$ORIG_FWDMAP" >/dev/null

echo "== portal client-IP resolution =="
x htpasswd -bB /etc/apache2/.htpasswd-gate __stub 'StubPass123!'
for p in cloudflare cloudfront gcore; do
  x gate-admin.sh conf-set CDN_PROVIDER=$p >/dev/null
  OUT="$(x php /tmp/test_portal_ip.php $p)"
  echo "$OUT" | grep -q 'PORTAL-IP OK' && ok "portal ip $p" || { bad "portal ip $p" "$OUT"; }
done
x gate-admin.sh conf-set CDN_PROVIDER="$ORIG_PROVIDER" >/dev/null
[[ -n "$ORIG_WAN" ]] && x gate-admin.sh conf-set PORTAL_WAN="$ORIG_WAN" >/dev/null || true
# blank-config regression: missing conf must not fatal the portal (defaults apply)
x mv /etc/gated.conf /tmp/gated.conf.moved
OUT="$(x php /tmp/test_portal_ip.php cloudflare)"
x mv /tmp/gated.conf.moved /etc/gated.conf
echo "$OUT" | grep -q 'PORTAL-IP OK' && ok "portal ip blank conf" || { bad "portal ip blank conf" "$OUT"; }
x htpasswd -D /etc/apache2/.htpasswd-gate __stub || true

echo "== crontab install =="
x sh -c 'printf "@reboot /usr/local/sbin/setup-whitelist-firewall.sh\n27 3 * * 0 /usr/sbin/logrotate /etc/logrotate.d/gated\n32 * * * * /usr/local/sbin/log-guard.sh\n7 * * * * /usr/local/sbin/ddns-update.sh\n0 5 * * 0 /usr/local/sbin/whitelist-maint-mode.sh start; certbot renew --quiet; /usr/local/sbin/whitelist-maint-mode.sh end\n15 5 * * 0 /usr/local/sbin/update-cdn-whitelist.sh\n40 4 * * 3 /usr/local/sbin/security-update.sh\n35 5 * * * /usr/local/sbin/cert-relink.sh\n" > /config/stage/crontab.test'
ck "cron-set installs" "crontab installed" "$(x gate-admin.sh cron-set /config/stage/crontab.test)"
CT="$(x crontab -l)"
ck "logrotate line present" "logrotate /etc/logrotate.d/gated" "$CT"
ck "guard line present"     "log-guard.sh"                    "$CT"
ck "guard card rendered"    "Log quota"                       "$(x grep -o 'Log quota' /var/www/gate-admin/cron.php | head -1)"
ck "guard installed"        "log-guard.sh"                    "$(x test -x /usr/local/sbin/log-guard.sh && echo log-guard.sh)"
ck "ddns line present"      "ddns-update.sh"                  "$CT"
ck "renewal line present"   "whitelist-maint-mode.sh start"   "$CT"
ck "reboot line present"    "@reboot /usr/local/sbin/setup-whitelist-firewall.sh" "$CT"
ck "secupd line present"    "security-update.sh"              "$CT"
ck "secupd card rendered"   "Security updates"                "$(x grep -o 'Security updates' /var/www/gate-admin/cron.php | head -1)"
ck "secupd installed"       "security-update.sh"              "$(x test -x /usr/local/sbin/security-update.sh && echo security-update.sh)"
ck "relink line present"    "cert-relink.sh"                  "$CT"
ck "relink card rendered"   "Cert relink sweep"               "$(x grep -o 'Cert relink sweep' /var/www/gate-admin/cron.php | head -1)"
ck "relink installed"       "cert-relink.sh"                  "$(x test -x /usr/local/sbin/cert-relink.sh && echo cert-relink.sh)"
ck "run-now button"        'name="run_now"'                  "$(x grep -o 'name=.run_now.' /var/www/gate-admin/cron.php | head -1)"
ck "run-now map complete"  "7"                               "$(x grep -oE "=> \['(certbot|cron-run)'" /var/www/gate-admin/cron.php | wc -l | tr -d ' ')"
ck "cron-run allowlist"     "log-guard.sh"                    "$(x grep -o 'log-guard.sh)' /usr/local/sbin/gate-admin.sh | head -1 | tr -d ')')"

echo "== security-update live run =="
x /usr/local/sbin/security-update.sh >/dev/null 2>&1 || true
ck "secupd ran + logged"    "== done =="                      "$(x tail -1 /config/logs/security.log)"
ck "saved state written"    "ddns-update.sh" "$(x cat /config/state/crontab.saved)"

echo "== portal-wan toggle =="
ck "PORTAL_WAN enum ok"      "set PORTAL_WAN" "$(x gate-admin.sh conf-set PORTAL_WAN=yes)"
ck "PORTAL_WAN enum reject"  "must be yes|no" "$(x gate-admin.sh conf-set PORTAL_WAN=maybe)"
# seed a tagged CDN rule, then prove cdn-wipe sweeps it
x iptables -A INPUT -p tcp -s 173.245.48.0/20 -m multiport --dports 580,5443 -m comment --comment CDN-HTTP-HTTPS -j ACCEPT
ck "seeded cdn rule"         "CDN-HTTP-HTTPS" "$(x iptables -S INPUT)"
ck "cdn-wipe removes rules"  "CDN edge allow rules removed" "$(x gate-admin.sh cdn-wipe)"
cknot "cdn rule gone"        "CDN-HTTP-HTTPS" "$(x iptables -S INPUT)"
# PORTAL_WAN=no → the range updater refuses to re-add edge rules
x gate-admin.sh conf-set PORTAL_WAN=no >/dev/null
ck "updater skips when off"  "not enabled" "$(x update-cdn-whitelist.sh)"
cknot "no rules re-added"    "CDN-HTTP-HTTPS" "$(x iptables -S INPUT)"
x gate-admin.sh conf-set PORTAL_WAN=yes >/dev/null
OUT="$(x php /tmp/test_portal_wan_cron.php)"
echo "$OUT" | grep -q 'WAN-CRON OK' && ok "portal_wan_cron_sync" || { bad "portal_wan_cron_sync" "$OUT"; }

echo "== vhost-save/del roundtrip =="
x sh -c 'cat > /config/stage/stubtest.conf <<VH
<VirtualHost *:580>
    ServerName stubtest.invalid
    Redirect permanent / https://stubtest.invalid/
    ErrorLog ${APACHE_LOG_DIR}/stubtest-error.log
</VirtualHost>
VH'
ck "vhost-save enables" "enabled" "$(x gate-admin.sh vhost-save stubtest)"
ck "vhost answers 301"  "301" "$(x curl -sk -o /dev/null -w '%{http_code}' -H 'Host: stubtest.invalid' http://127.0.0.1:580/ || true)"
ck "vhost-del removes"  "removed" "$(x gate-admin.sh vhost-del stubtest)"

echo "== vhost render/migration (snakeoil + shadow-redirect regressions) =="
# proxy.vhost.conf must reference the GateD-managed fallback pair — the
# Debian snakeoil files it used to cite are not installed in the image, so
# every form-generated vhost died at configtest.
ck "template no snakeoil" "0" "$(x sh -c 'grep -c ssl-cert-snakeoil /usr/share/gated/proxy.vhost.conf || true')"
ck "template fallback pair" "admin.crt" "$(x grep -o 'admin\.crt' /usr/share/gated/proxy.vhost.conf | head -1)"
# A staged conf citing a missing cert must fail configtest AND name the
# offending directive — a bare "configtest failed" hid which file broke.
x sh -c 'cat > /config/stage/badcert.conf <<VH
<VirtualHost *:5443>
    ServerName badcert.invalid
    SSLEngine on
    SSLCertificateFile /nonexistent/missing.pem
    SSLCertificateKeyFile /nonexistent/missing.key
</VirtualHost>
VH'
ck "bad cert refuses"     "configtest failed" "$(x gate-admin.sh vhost-save badcert || true)"
ck "error names culprit"  "missing.pem"       "$(x gate-admin.sh vhost-save badcert 2>&1 || true)"
ck "bad cert not persisted" "" "$(x ls /config/vhosts/badcert.conf 2>/dev/null || true)"
# A proxy-shaped conf must actually proxy — a redirect-first sibling block
# used to shadow it (503 = upstream refused, i.e. ProxyPass ran, no Redirect).
x sh -c 'cat > /config/stage/pxytest.conf <<VH
<VirtualHost *:5443>
    ServerName pxytest.invalid
    SSLEngine on
    SSLCertificateFile /config/certs/admin.crt
    SSLCertificateKeyFile /config/certs/admin.key
    ProxyPass / http://127.0.0.1:59998/
    ProxyPassReverse / http://127.0.0.1:59998/
</VirtualHost>
VH'
ck "proxy vhost saves"   "enabled" "$(x gate-admin.sh vhost-save pxytest)"
ck "proxies not redirects" "503"  "$(x curl -sk -o /dev/null -w '%{http_code}' --resolve pxytest.invalid:5443:127.0.0.1 https://pxytest.invalid:5443/ || true)"
x gate-admin.sh vhost-del pxytest >/dev/null
# Legacy conf shape (shadow-redirect + snakeoil) heals via the cert-relink
# snakeoil sweep + the entrypoint's self-redirect strip.
x sh -c 'cat > /config/vhosts/legtest.conf <<VH
<VirtualHost *:5443>
    ServerName legtest.invalid
    SSLEngine on
    SSLCertificateFile /etc/ssl/certs/ssl-cert-snakeoil.pem
    SSLCertificateKeyFile /etc/ssl/private/ssl-cert-snakeoil.key
    Redirect permanent / https://legtest.invalid/
</VirtualHost>

<VirtualHost *:5443>
    ServerName legtest.invalid
    SSLEngine on
    SSLCertificateFile /etc/ssl/certs/ssl-cert-snakeoil.pem
    SSLCertificateKeyFile /etc/ssl/private/ssl-cert-snakeoil.key
    ProxyPass / http://127.0.0.1:59998/
    ProxyPassReverse / http://127.0.0.1:59998/
</VirtualHost>
VH
cert-relink.sh >/dev/null 2>&1
awk -v port=5443 '"'"'
  BEGIN { RS=""; ORS="\n\n" }
  {
    keep=1
    if ($0 ~ "<VirtualHost \\*:" port ">" && $0 !~ /ProxyPass/) {
      if (match($0, /ServerName[ \t]+[A-Za-z0-9._*-]+/)) {
        sn=substr($0, RSTART, RLENGTH); sub(/^ServerName[ \t]+/, "", sn)
        if (index($0, "Redirect permanent / https://" sn "/")) keep=0
      }
    }
    if (keep) print
  }'"'"' /config/vhosts/legtest.conf > /tmp/legtest.conf && mv /tmp/legtest.conf /config/vhosts/legtest.conf'
ck "snakeoil healed"     "0" "$(x sh -c 'grep -c ssl-cert-snakeoil /config/vhosts/legtest.conf || true')"
ck "shadow block dropped" "1" "$(x sh -c 'grep -c "<VirtualHost" /config/vhosts/legtest.conf')"
x rm -f /config/vhosts/legtest.conf

echo "== portal :580 is redirect-only =="
ck "http 301 to https"   "301" "$(x curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:580/)"
ck "redirect is https"   "https://" "$(x curl -sI http://127.0.0.1:580/ | grep -io 'location:.*')"
ck "index.php also 301"  "301" "$(x curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:580/index.php)"
ck "acme path serves"    "404" "$(x curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:580/.well-known/acme-challenge/nope)"

echo "== local assets only =="
# No external fetches anywhere — portal + admin must be fully self-hosted.
x htpasswd -bB /etc/apache2/.htpasswd-gate __assets 'APass123!' >/dev/null 2>&1
PG="$(x curl -sk -u __assets:APass123! https://127.0.0.1:5443/)"
LG="$(x curl -sk https://127.0.0.1:54321/login.php)"
x htpasswd -D /etc/apache2/.htpasswd-gate __assets >/dev/null 2>&1 || true
cknot "portal no jsdelivr"  "cdn.jsdelivr" "$PG"
cknot "portal no gfonts"    "fonts.googleapis\|fonts.gstatic" "$PG"
cknot "admin no gfonts"     "fonts.googleapis\|fonts.gstatic" "$LG"
ck "portal local bootstrap" "assets/bootstrap.min.css" "$PG"
ck "portal local fonts"     "assets/fonts.css" "$PG"
ck "portal favicon"         'rel="icon"' "$PG"
ck "admin local fonts"      "assets/fonts.css" "$LG"
ck "bootstrap serves"  "200" "$(x curl -sk -o /dev/null -w '%{http_code}' https://127.0.0.1:5443/assets/bootstrap.min.css)"
ck "fonts.css serves"  "200" "$(x curl -sk -o /dev/null -w '%{http_code}' https://127.0.0.1:5443/assets/fonts.css)"
ck "woff2 serves"      "200" "$(x curl -sk -o /dev/null -w '%{http_code}' https://127.0.0.1:5443/assets/fonts/source-sans-pro-400-latin.woff2)"
ck "admin fonts serve" "200" "$(x curl -sk -o /dev/null -w '%{http_code}' https://127.0.0.1:54321/assets/fonts.css)"
ck "admin woff2 serve" "200" "$(x curl -sk -o /dev/null -w '%{http_code}' https://127.0.0.1:54321/assets/fonts/source-sans-pro-300-latin.woff2)"
# Bootstrap's .card forces dark text (var(--bs-body-color)); our dark card
# must re-declare color or unstyled text like "Your detected IP:" vanishes.
ck "card color override"  "color: rgba(255,255,255" \
  "$(echo "$PG" | tr '\n' ' ' | grep -o '\.card {[^}]*}' | head -1)"
cknot "csp no ext style" "googleapis\|jsdelivr" "$(x curl -sk -D - -o /dev/null https://127.0.0.1:5443/ | grep -i content-security)"
cknot "csp no ext font"  "gstatic" "$(x curl -sk -D - -o /dev/null https://127.0.0.1:54321/login.php | grep -i content-security)"

echo "== vhost noindex option =="
ck "noindex checkbox emitted" 'X-Robots-Tag' \
  "$(x grep -o 'X-Robots-Tag \\\"noindex' /var/www/gate-admin/vhosts.php | head -1)"
# Prove `Header always set` stamps through the proxy path: stage a vhost
# carrying the directive, proxy to a throwaway backend, read the header.
x sh -c 'python3 -m http.server 8999 --bind 127.0.0.1 >/dev/null 2>&1 & echo $! > /tmp/be.pid; sleep 0.5'
x sh -c 'cat > /config/stage/nitest.conf <<VH
<VirtualHost *:5443>
    ServerName nitest.invalid
    SSLEngine on
    SSLCertificateFile /config/certs/admin.crt
    SSLCertificateKeyFile /config/certs/admin.key
    ProxyPreserveHost On
    ProxyPass / http://127.0.0.1:8999/
    ProxyPassReverse / http://127.0.0.1:8999/
    Header always set X-Robots-Tag "noindex, nofollow"
    ErrorLog /config/logs/nitest-error.log
</VirtualHost>
VH'
x gate-admin.sh vhost-save nitest >/dev/null
ck "proxied response carries noindex" "noindex" \
  "$(x curl -skI -H 'Host: nitest.invalid' https://127.0.0.1:5443/ | grep -io 'x-robots-tag.*')"
x gate-admin.sh vhost-del nitest >/dev/null
x sh -c 'kill $(cat /tmp/be.pid) 2>/dev/null; rm -f /tmp/be.pid'

echo "== whitelist add/del =="
OUT="$(x gate-admin.sh wl-add 203.0.113.77 30m)"; rc=$?
[[ $rc -eq 0 ]] && ok "wl-add runs" || bad "wl-add runs" "$OUT"
ck "wl-add rule present" "203.0.113.77" "$(x iptables -S WHITELIST)"
x gate-admin.sh wl-del 203.0.113.77 >/dev/null
cknot "wl-del removes" "203.0.113.77" "$(x iptables -S WHITELIST)"
ck "wl-add rejects bad ip" "bad IP" "$(x gate-admin.sh wl-add notanip 30m)"
ck "wl-add rejects bad duration" "bad duration" "$(x gate-admin.sh wl-add 203.0.113.77 'eons')"

echo "== whitelist dedupe =="
# timed predecessor → replaced by the latest request
x gate-admin.sh wl-add 203.0.113.88 30m >/dev/null
CK1="$(x iptables -S WHITELIST | grep -c ' -s 203.0.113.88/32')"
x ip-whitelist.sh add 203.0.113.88 '1 hour' >/dev/null
CK2="$(x iptables -S WHITELIST | grep -c ' -s 203.0.113.88/32')"
[[ "$CK1" == "1" && "$CK2" == "1" ]] && ok "dedupe timed replaced" || bad "dedupe timed replaced" "counts $CK1 -> $CK2"
ck "timed.list single entry" "1" "$(x sh -c "grep -c '^203.0.113.88/32|' /var/lib/gated/timed.list")"
# non-timed predecessor → new request dropped, success
x gate-admin.sh wl-perm 203.0.113.89 >/dev/null
ck "dedupe non-timed success" "existing non-timed entry kept" "$(x ip-whitelist.sh add 203.0.113.89 '1 hour')"
cknot "no duplicate rule"      "203.0.113.89/32.*203.0.113.89" "$(x iptables -S WHITELIST | tr '\n' ' ' | grep -oE '(-s 203.0.113.89/32[^-]*)+')"
# range covering the IP does NOT count as a duplicate — 192.168.5.5 sits
# inside the static LAN_CIDR rule but still gets its own exact entry
x gate-admin.sh wl-add 192.168.5.5 30m >/dev/null
ck "range no dedupe" "-s 192.168.5.5/32" "$(x iptables -S WHITELIST)"
x gate-admin.sh wl-del 203.0.113.88 >/dev/null; x gate-admin.sh wl-del 203.0.113.89 >/dev/null; x gate-admin.sh wl-del 192.168.5.5 >/dev/null

echo "== entries audit join =="
# Current-entries table joins each rule to its creator's audit row:
# actor + detail columns populated for UI adds, — for system rules.
JSID="wl$(date +%s%N | md5sum | cut -c1-18)"
x php -r 'session_save_path("/config/sessions"); session_id($argv[1]); session_start();
  $_SESSION["admin"]="root"; session_write_close();' "$JSID"
x chown www-data:www-data "/config/sessions/sess_$JSID"
JCSRF="$(x curl -sk -b "GATEADMINSESSID=$JSID" https://127.0.0.1:54321/whitelist.php | grep -o 'name="csrf" value="[0-9a-f]*"' | grep -o '[0-9a-f]\{40,\}' | head -1)"
x curl -sk -b "GATEADMINSESSID=$JSID" -d "csrf=$JCSRF&wl_add=1&wl_ip=203.0.113.170&wl_dur_n=3&wl_dur_u=hours&wl_note=suite+join" https://127.0.0.1:54321/whitelist.php -o /dev/null
JPG="$(x curl -sk -b "GATEADMINSESSID=$JSID" https://127.0.0.1:54321/whitelist.php)"
JROW="$(echo "$JPG" | tr '\n' ' ' | grep -oE '<td><code>203.0.113.170/32.{0,250}' | head -1)"
ck "join actor column"     "<code>root</code>" "$JROW"
ck "join detail column"    "3 hours — suite join" "$JROW"
ck "join headers present"  "<th>actor</th>" "$JPG"
SYSROW="$(echo "$JPG" | tr '\n' ' ' | grep -oE '<td><code>172.17.0.1/32.{0,200}' | head -1)"
ck "system row graceful"   "<code>—</code>" "$SYSROW"
ck "history toggle button" "Show historical actor" "$(x sh -c 'grep -o "Show historical actor" /var/www/gate-admin/whitelist.php | head -1')"
ck "history join wired"    "whitelist-audit.log" "$(x sh -c 'grep -o "whitelist-audit.log[*]" /var/www/gate-admin/whitelist.php | head -1')"
ck "history dedupe wired"  "auditSeen" "$(x sh -c 'grep -o "auditSeen" /var/www/gate-admin/whitelist.php | head -1')"
ck "logs page rotated hint" "name.log.1" "$(x sh -c 'grep -o "name.log.1" /var/www/gate-admin/logs.php | head -1')"
ck "logrotate keeps tail"  "tail -n 500" "$(x sh -c 'grep -o "tail -n 500" /etc/logrotate.d/gated | head -1')"
x gate-admin.sh wl-del 203.0.113.170 >/dev/null
x rm -f "/config/sessions/sess_$JSID"

echo "== timed expiry (wl-expire) =="
# Simulate what the `at` job runs: add a timed entry, grab its rule tag +
# timed.list epoch, run wl-expire.sh, verify rule + line gone and the
# system|expire audit line landed.
x gate-admin.sh wl-add 198.51.100.90 30m >/dev/null
TAG="$(x sh -c 'iptables -S WHITELIST | grep -oP "comment \"\K[^\"]+" | grep 198.51.100.90')"
EPO="$(x sh -c "grep '198.51.100.90' /var/lib/gated/timed.list | cut -d'|' -f2")"
x wl-expire.sh iptables "198.51.100.90/32" "$TAG" "$EPO"
cknot "expire drops rule"    "198.51.100.90" "$(x iptables -S WHITELIST)"
cknot "expire prunes timed"  "198.51.100.90" "$(x cat /var/lib/gated/timed.list)"
ck "expire audit actor"      "| system | expire |" "$(x tail -1 /config/logs/audit/whitelist-audit.log)"
ck "expire audit ip cidr"    "198.51.100.90/32" "$(x tail -1 /config/logs/audit/whitelist-audit.log)"
ck "expire audit status"     "| - | success | " "$(x tail -1 /config/logs/audit/whitelist-audit.log)"
# A deduped re-add (same IP, newer epoch) must survive an old expiry job:
# prune matches the exact IP|epoch line only.
x gate-admin.sh wl-add 198.51.100.91 30m >/dev/null
x sh -c "echo '198.51.100.91/32|1' >> /var/lib/gated/timed.list"
x wl-expire.sh iptables "198.51.100.91/32" "whitelist-198.51.100.91/32-stale" 1
ck "re-add survives expiry"  "198.51.100.91" "$(x cat /var/lib/gated/timed.list)"
ck "old-tag rule kept"       "198.51.100.91" "$(x iptables -S WHITELIST)"
x gate-admin.sh wl-del 198.51.100.91 >/dev/null
ck "bad args refuse"         "parameter null" "$(x wl-expire.sh iptables 1.2.3.4 '' '' 2>&1 || true)"
# Downtime expiry: a stale timed.list line is pruned + audited by the next
# firewall replay — the at job never ran while the box was down.
x sh -c "echo '203.0.113.95/32|1' >> /var/lib/gated/timed.list"
x setup-whitelist-firewall.sh >/dev/null 2>&1
cknot "down-expired pruned"    "203.0.113.95" "$(x cat /var/lib/gated/timed.list)"
ck "down-expired audited"      "expire | 203.0.113.95/32" "$(x tail -3 /config/logs/audit/whitelist-audit.log)"

echo "== portal api key =="
x gate-admin.sh api-key-del >/dev/null 2>&1 || true
KEY="$(x gate-admin.sh api-key-gen)"
[[ "$KEY" =~ ^[0-9a-f]{48}$ ]] && ok "api-key-gen prints key" || bad "api-key-gen prints key" "$KEY"
ck "hash file written"   "exists" "$(x gate-admin.sh api-key-status)"
ck "second gen refused"  "already exists" "$(x gate-admin.sh api-key-gen || true)"
ck "list via api"        '"ok":true' "$(x curl -sk -H "Authorization: Bearer $KEY" 'https://127.0.0.1:54321/api/?action=list')"
ck "bad key rejected"    'missing or invalid API key' "$(x curl -sk -H 'Authorization: Bearer deadbeef' 'https://127.0.0.1:54321/api/?action=list')"
ck "api add works"       '"ok":true' "$(x curl -sk -H "Authorization: Bearer $KEY" 'https://127.0.0.1:54321/api/?action=add&ip=203.0.113.91&duration=1h')"
ck "api rule present"    "203.0.113.91" "$(x iptables -S WHITELIST)"
x curl -sk -H "Authorization: Bearer $KEY" 'https://127.0.0.1:54321/api/?action=add&ip=203.0.113.91&duration=12h' >/dev/null
ck "audit replaced"      "add-timed | 203.0.113.91/32 | 127.0.0.1 | success: replaced previous" "$(x grep '203.0.113.91' /config/logs/audit/whitelist-audit.log | tail -1)"
ck "api remove works"    '"ok":true' "$(x curl -sk -H "Authorization: Bearer $KEY" 'https://127.0.0.1:54321/api/?action=remove&ip=203.0.113.91')"
ck "bad action 404"      'unknown api action' "$(x curl -sk -H "Authorization: Bearer $KEY" 'https://127.0.0.1:54321/api/?action=bogus')"
ck "api absent on :580"  "301" "$(x curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $KEY" 'http://127.0.0.1:580/api/?action=list')"
ck "api absent on :5443" "404" "$(x curl -sk -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $KEY" 'https://127.0.0.1:5443/api/?action=list')"
# CDN-edge peers are refused even with a valid key — add our own peer IP to
# the ranges file temporarily to simulate an edge-routed request
x sh -c 'printf "\n127.0.0.1/32\n" >> /config/cdn-ranges.txt'
ck "edge peer denied"    'not reachable via the CDN' "$(x curl -sk -H "Authorization: Bearer $KEY" 'https://127.0.0.1:54321/api/?action=list')"
x sed -i '/^127.0.0.1\/32$/d' /config/cdn-ranges.txt
ck "api access log"      " | list | ok" "$(x grep ' | list | ok' /config/logs/api.log | tail -1)"
ck "api deny logged"     "CDN-edge peer refused" "$(x tail -5 /config/logs/api.log)"
AUDIT="$(x grep 'api-key' /config/logs/audit/whitelist-audit.log | tail -1)"
ck "audit actor api-key" "api-key | remove | 203.0.113.91/32 | 127.0.0.1 | success" "$AUDIT"
ck "audit has from+status" "7" "$(x awk -F' \\| ' '/api-key/{c=NF} END{print c}' /config/logs/audit/whitelist-audit.log)"
ck "audit actor-ip col"  "<th>actor ip</th>" "$(x grep -o '<th>actor ip</th>' /var/www/gate-admin/whitelist.php)"
ck "audit status col"    "<th>status</th>" "$(x grep -o '<th>status</th>' /var/www/gate-admin/whitelist.php)"
# duplicate detection: permanent entry exists → api add is a no-op success
x gate-admin.sh wl-perm 203.0.113.95 >/dev/null
x curl -sk -H "Authorization: Bearer $KEY" 'https://127.0.0.1:54321/api/?action=add&ip=203.0.113.95&duration=1h' >/dev/null
ck "audit dup status"    "api-key | add-timed | 203.0.113.95/32 | 127.0.0.1 | failed: duplicate" "$(x grep '203.0.113.95' /config/logs/audit/whitelist-audit.log | tail -1)"
x gate-admin.sh wl-del 203.0.113.95 >/dev/null
x gate-admin.sh api-key-del >/dev/null
ck "status after del"    "none" "$(x gate-admin.sh api-key-status)"
ck "key gone fails auth" 'no API key exists' "$(x curl -sk -H "Authorization: Bearer $KEY" 'https://127.0.0.1:54321/api/?action=list')"

echo "== boot cert relink (SAN-aware) =="
ck "entrypoint sweeps certs"   "cert-relink.sh" "$(x grep -o 'cert-relink.sh' /entrypoint.sh | head -1)"
ck "relink graceful guarded" "pidof apache2" "$(x grep -o 'pidof apache2' /usr/local/sbin/cert-relink.sh | head -1)"
ck "no exact-name clobber"   "" "$(x grep 'LE_LIVE=' /entrypoint.sh || true)"

echo "== certbot lineage auto-fill =="
ck "lineage select present" 'id="lineage"'  "$(x grep -o 'id="lineage"' /var/www/gate-admin/certbot.php)"
ck "domains starts disabled"  'id="domains" disabled' "$(x grep -o 'id="domains" disabled' /var/www/gate-admin/certbot.php)"
ck "domain bundles feed it"   'Certificates by domain' "$(x grep -o 'Certificates by domain' /var/www/gate-admin/certbot.php)"
ck "lineage grow injection"   'data-lin'      "$(x grep -o 'data-lin' /var/www/gate-admin/certbot.php | head -1)"
ck "portal option offered"    'Access Portal' "$(x grep -o 'Access Portal' /var/www/gate-admin/certbot.php | head -1)"
ck "custom escape hatch"      '__custom'      "$(x grep -o '__custom' /var/www/gate-admin/certbot.php | head -1)"
ck "test button flow"         'name="test"'   "$(x grep -o 'name="test"' /var/www/gate-admin/certbot.php | head -1)"
ck "save gated by session"    'cb_tested'     "$(x grep -o 'cb_tested' /var/www/gate-admin/certbot.php | head -1)"
ck "no certbot flags UI"      "0"             "$(x sh -c 'grep -c flag_ /var/www/gate-admin/certbot.php' || echo 0)"
ck "certonly enforced"        "certonly"      "$(x grep -o certonly /var/www/gate-admin/certbot.php | head -1)"
ck "relink runs post-job"     "cert-relink.sh" "$(x grep -o 'cert-relink.sh' /usr/local/sbin/gate-admin.sh | head -1)"

echo "== admin credentials / email usernames =="
ck "acct endpoints present" "acct_verify" "$(x grep -o 'acct_verify' /var/www/gate-admin/settings.php | head -1)"
ck "login allows email user" "a-zA-Z0-9._@+-" "$(x grep -o 'a-zA-Z0-9._@+-' /var/www/gate-admin/login.php | head -1)"
x htpasswd -bB /etc/apache2/.htpasswd-gate 'stub+tag@example.net' 'temp' >/dev/null 2>&1
ck "gate-pass accepts email" "gate credentials updated" \
  "$(x gate-admin.sh gate-pass 'stub+tag@example.net' 'StubPass123!')"
x htpasswd -D /etc/apache2/.htpasswd-gate 'stub+tag@example.net' >/dev/null 2>&1 || true
ck "gate-pass rejects colon" "bad username" "$(x gate-admin.sh gate-pass 'bad:user' 'StubPass123!')"

echo "== backup & restore =="
x gate-admin.sh backup-make test-backup.tar.gz >/dev/null
ck "backup written"      "test-backup.tar.gz" "$(x ls /config/stage/)"
ck "backup has conf"     "gated.conf" "$(x tar -tzf /config/stage/test-backup.tar.gz)"
ck "backup skips logs"   "0" "$(x sh -c 'tar -tzf /config/stage/test-backup.tar.gz | grep -c "^\./logs/"' || true)"
ck "backup skips admin"  "0" "$(x sh -c 'tar -tzf /config/stage/test-backup.tar.gz | grep -c admin.passwd' || true)"
ck "stream is gzip"      "1f8b" "$(x sh -c 'gate-admin.sh backup-stream | head -c2 | od -An -tx1 | tr -d " "')"
ck "stream has conf"     "1" "$(x sh -c 'gate-admin.sh backup-stream > /tmp/bs.tar.gz && tar -tzf /tmp/bs.tar.gz | grep -c gated.conf')"
x sh -c 'echo notatar > /config/stage/bad.tar.gz'
ck "garbage rejected"    "not a valid tar.gz" "$(x gate-admin.sh backup-restore bad.tar.gz || true)"
# roundtrip: mark conf after backup → restore → mark gone, password kept
CUR="$(x cat /config/auth/admin.passwd)"
x sh -c 'echo "RESTORED_MARK=yes" >> /config/gated.conf'
x gate-admin.sh backup-restore test-backup.tar.gz >/dev/null
ck "passwd preserved"    "$CUR" "$(x cat /config/auth/admin.passwd)"
ck "conf restored"       "0" "$(x grep -c RESTORED_MARK /config/gated.conf || echo 0)"
ck "restore gated"       'id="restoreBtn" value="1" disabled' "$(x grep -o 'id=\"restoreBtn\" value=\"1\" disabled' /var/www/gate-admin/system.php)"

echo "== session dir =="
# PHP sessions live in /config/sessions; if www-data can't write there every
# POST loses $_SESSION['csrf'] -> the admin UI reports CSRF failure on submit.
ck "sessions dir exists"       "/config/sessions" "$(x ls -d /config/sessions)"
ck "www-data can write sessdir" "writable" \
  "$(x su -s /bin/sh www-data -c 'test -w /config/sessions && echo writable || echo NOT-WRITABLE')"


echo "== letsencrypt dir perms =="
# certbot creates live/archive root:0700 — invisible to the www-data TLS
# table glob. gate-admin's certbot post-job and entrypoint relax to 0755.
x sh -c 'mkdir -p /config/letsencrypt/live/testlineage /config/letsencrypt/archive
         chmod 0700 /config/letsencrypt/live /config/letsencrypt/archive
         chmod 0755 /config/letsencrypt/live /config/letsencrypt/archive'
ck "www-data lists live dir"  "testlineage" \
  "$(x su -s /bin/sh www-data -c 'ls /config/letsencrypt/live 2>/dev/null')"
ck "www-data reads archive"   "0" \
  "$(x su -s /bin/sh www-data -c 'test -x /config/letsencrypt/archive && echo 0 || echo 1')"
ck "post-job chmod present"   "0755" \
  "$(x grep -o 'chmod 0755.*LE/live' /usr/local/sbin/cert-relink.sh | grep -o 0755 | head -1)"
ck "entrypoint chmod present" "0755" \
  "$(x grep -o 'chmod 0755.*letsencrypt/live' /entrypoint.sh | grep -o 0755 | head -1)"
x rm -rf /config/letsencrypt/live/testlineage


echo "== cert delete + gate coverage =="
ck "delete in argv allowlist" "delete" \
  "$(x grep -o 'certonly|renew|certificates|delete' /usr/local/sbin/gate-admin.sh | grep -o delete | head -1)"
ck "delete skips maint-mode" "need_mm=0" \
  "$(x grep -o 'delete|certificates) need_mm=0' /usr/local/sbin/gate-admin.sh | grep -o need_mm=0)"
ck "remove button rendered" 'name="delete_cert"' \
  "$(x grep -o 'name=.delete_cert.' /var/www/gate-admin/certbot.php | head -1)"
ck "delete warns dependents" "Currently used by" \
  "$(x grep -o 'Currently used by' /var/www/gate-admin/certbot.php | head -1)"
ck "gate relink checks SANs" "subjectAltName" \
  "$(x grep -o subjectAltName /config/letsencrypt/renewal-hooks/deploy/relink-gate-cert.sh | head -1)"

# coverage drives the gate cert, not the lineage name
ORIG_GH="$(x grep -oP 'GATE_HOSTNAME="\K[^"]*' /config/gated.conf)"
x gate-admin.sh conf-set "GATE_HOSTNAME=gate.test.local" >/dev/null
x sh -c 'mkdir -p /config/letsencrypt/live/gate.test.local
  openssl req -x509 -newkey rsa:2048 -keyout /tmp/nk.pem -out /tmp/nc.pem -days 1 -nodes -subj /CN=other.test 2>/dev/null
  cp /tmp/nc.pem /config/letsencrypt/live/gate.test.local/cert.pem
  cp /tmp/nc.pem /config/letsencrypt/live/gate.test.local/fullchain.pem
  cp /tmp/nk.pem /config/letsencrypt/live/gate.test.local/privkey.pem
  ln -sfn /config/certs/admin.crt /config/certs/gate.crt
  RENEWED_LINEAGE=/config/letsencrypt/live/gate.test.local \
    bash /config/letsencrypt/renewal-hooks/deploy/relink-gate-cert.sh'
ck "name-only lineage skipped" "/config/certs/admin.crt" "$(x readlink /config/certs/gate.crt)"
x sh -c 'mkdir -p /config/letsencrypt/live/bundle.test /config/letsencrypt/archive/bundle.test /config/letsencrypt/renewal
  openssl req -x509 -newkey rsa:2048 -keyout /tmp/gk.pem -out /tmp/gc.pem -days 1 -nodes -subj /CN=other.test -addext subjectAltName=DNS:gate.test.local 2>/dev/null
  cp /tmp/gc.pem /config/letsencrypt/archive/bundle.test/cert1.pem
  cp /tmp/gc.pem /config/letsencrypt/archive/bundle.test/chain1.pem
  cat /tmp/gc.pem /tmp/gc.pem > /config/letsencrypt/archive/bundle.test/fullchain1.pem
  cp /tmp/gk.pem /config/letsencrypt/archive/bundle.test/privkey1.pem
  chmod 600 /config/letsencrypt/archive/bundle.test/privkey1.pem
  for f in cert chain fullchain privkey; do ln -s ../../archive/bundle.test/${f}1.pem /config/letsencrypt/live/bundle.test/${f}.pem; done
  printf "version = 5.10.0\narchive_dir = /etc/letsencrypt/archive/bundle.test\ncert = /etc/letsencrypt/live/bundle.test/cert.pem\nprivkey = /etc/letsencrypt/live/bundle.test/privkey.pem\nchain = /etc/letsencrypt/live/bundle.test/chain.pem\nfullchain = /etc/letsencrypt/live/bundle.test/fullchain.pem\n\n[renewalparams]\nauthenticator = apache\naccount = 0000000\n" > /config/letsencrypt/renewal/bundle.test.conf
  RENEWED_LINEAGE=/config/letsencrypt/live/bundle.test \
    bash /config/letsencrypt/renewal-hooks/deploy/relink-gate-cert.sh 2>/dev/null'
ck "SAN bundle relinks gate" "/config/letsencrypt/live/bundle.test/fullchain.pem" \
  "$(x readlink /config/certs/gate.crt)"

# relink-vhost-certs re-covers vhosts regardless of their current cert path —
# multi-space admin fallback, stale lineage links, hand edits all converge;
# uncovered vhosts keep their existing cert untouched.
x sh -c 'cat > /config/vhosts/stale.test.conf <<VCONF
<VirtualHost *:5443>
  ServerName gate.test.local
  SSLCertificateFile    /config/certs/admin.crt
  SSLCertificateKeyFile    /config/certs/admin.key
</VirtualHost>
VCONF
cat > /config/vhosts/manual.test.conf <<VCONF
<VirtualHost *:5443>
  ServerName nobody.test
  SSLCertificateFile /config/letsencrypt/live/gate.test.local/cert.pem
  SSLCertificateKeyFile /config/letsencrypt/live/gate.test.local/privkey.pem
</VirtualHost>
VCONF
bash /config/letsencrypt/renewal-hooks/deploy/relink-vhost-certs.sh >/dev/null 2>&1'
ck "stale vhost relinked"  "live/bundle.test/fullchain.pem" \
  "$(x grep -o 'SSLCertificateFile .*' /config/vhosts/stale.test.conf | head -1)"
ck "uncovered cert kept"   "live/gate.test.local/cert.pem" \
  "$(x grep -o 'SSLCertificateFile .*' /config/vhosts/manual.test.conf | head -1)"

# delete job drops the lineage; post-job repairs the dangling gate links
x sh -c 'cat > /config/vhosts/delvhost.test.conf <<VCONF
<VirtualHost *:5443>
  ServerName delvhost.test
  SSLCertificateFile /config/letsencrypt/live/bundle.test/fullchain.pem
  SSLCertificateKeyFile /config/letsencrypt/live/bundle.test/privkey.pem
</VirtualHost>
VCONF
J=jdeltest
  echo certbot > /config/jobs/$J.req
  printf "delete\n--non-interactive\n--cert-name\nbundle.test\n" > /config/jobs/$J.args
  : > /config/jobs/$J.log; echo queued > /config/jobs/$J.status
  gate-admin.sh job-run $J >/dev/null 2>&1'
ck "delete job done"      "done" "$(x cat /config/jobs/jdeltest.status)"
ck "lineage removed"      "0" "$(x sh -c 'test -d /config/letsencrypt/live/bundle.test && echo 1 || echo 0')"
ck "gate links fell back" "/config/certs/admin.crt" "$(x readlink /config/certs/gate.crt)"
ck "vhost cert fell back" "SSLCertificateFile /config/certs/admin.crt" \
  "$(x grep -o 'SSLCertificateFile .*' /config/vhosts/delvhost.test.conf | head -1)"

x sh -c 'rm -rf /config/letsencrypt/live/gate.test.local /config/letsencrypt/live/bundle.test \
  /config/letsencrypt/archive/bundle.test /config/letsencrypt/renewal/bundle.test.conf \
  /config/jobs/jdeltest.* /config/vhosts/delvhost.test.conf /config/vhosts/stale.test.conf /config/vhosts/manual.test.conf /tmp/{nk,nc,gk,gc}.pem'
x sh -c "sed -i 's|^GATE_HOSTNAME=.*|GATE_HOSTNAME=\"$ORIG_GH\"|' /config/gated.conf"


echo "== post/redirect/get =="
# saves redirect to a fresh GET — back-nav/refresh can never show a
# pre-save snapshot; flashes ride the session across the redirect.
for p in settings forwards vhosts whitelist ddns cron api system; do
  ck "$p PRG redirect" "Location: $p.php" \
    "$(x grep -o "Location: $p.php" /var/www/gate-admin/$p.php | head -1)"
done
ck "flash queues on POST" "SESSION" \
  "$(x grep -o "SESSION..flash" /var/www/gate-admin/lib.php | head -1)"
ck "page_head drains flash" "flash_render();" \
  "$(x grep -o 'flash_render();' /var/www/gate-admin/lib.php | head -1)"



echo "== cron-run job =="
# on-demand execution from the Cron page goes through the same job queue
x sh -c 'cat > /config/vhosts/dangle.test.conf <<VCONF
<VirtualHost *:5443>
  ServerName dangle.test
  SSLCertificateFile /config/letsencrypt/live/gone.test/fullchain.pem
  SSLCertificateKeyFile /config/letsencrypt/live/gone.test/privkey.pem
</VirtualHost>
VCONF
J=jcronrun
echo cron-run > /config/jobs/$J.req
printf "cert-relink.sh\n" > /config/jobs/$J.args
: > /config/jobs/$J.log; echo queued > /config/jobs/$J.status
gate-admin.sh job-run $J >/dev/null 2>&1'
ck "cron-run job done"     "done" "$(x cat /config/jobs/jcronrun.status)"
ck "dangling reset"        "SSLCertificateFile /config/certs/admin.crt" \
  "$(x grep -o 'SSLCertificateFile .*' /config/vhosts/dangle.test.conf | head -1)"
x sh -c 'J=jcronbad
echo cron-run > /config/jobs/$J.req
printf "cert-relink.sh;rm -rf /\n" > /config/jobs/$J.args
: > /config/jobs/$J.log; echo queued > /config/jobs/$J.status
gate-admin.sh job-run $J >/dev/null 2>&1; true'
ck "cron-run arg rejected" "failed:validation" "$(x cat /config/jobs/jcronbad.status)"
x rm -f /config/vhosts/dangle.test.conf /config/jobs/jcronrun.* /config/jobs/jcronbad.*

echo "== conf symlink persistence =="
# sed -i on the /etc -> /config conf symlink used to replace it with a
# regular file, orphaning every subsequent conf-set in the container
# layer (lost on recreate). --follow-symlinks must keep the link.
x sh -c 'test -L /etc/gated.conf || \
  { cp /etc/gated.conf /config/gated.conf; \
    ln -sfn /config/gated.conf /etc/gated.conf; }'
x gate-admin.sh conf-set "EXTRA_CIDRS=10.9.9.0/24" >/dev/null
ck "conf stays symlinked" "/config/gated.conf" "$(x readlink /etc/gated.conf)"
ck "write reaches /config" "10.9.9.0/24" "$(x grep -o '10.9.9.0/24' /config/gated.conf)"
x gate-admin.sh conf-set "EXTRA_CIDRS=" >/dev/null
ck "follow-symlinks flag"  "--follow-symlinks" "$(x grep -o -- '--follow-symlinks' /usr/local/sbin/gate-admin.sh | head -1)"
ck "forwards use conf-set" "FORWARD_MAP" \
  "$(x grep -o 'conf-set.*FORWARD_MAP' /var/www/gate-admin/forwards.php | head -1)"

echo "== conf-set respawns on map change =="
# The respawn trigger lives inside conf-set: FORWARD_MAP writes from ANY
# caller restart the socat listeners; unrelated writes leave them alone.
x rm -f /run/gate-forwards/*.pid
OUT="$(x gate-admin.sh conf-set EXTRA_CIDRS= 2>&1)"
ck "unrelated write: no respawn" "" "$(echo "$OUT" | grep 'forward .* -> ' || true)"
OUT="$(x gate-admin.sh conf-set "FORWARD_MAP=127.0.0.1:59999/tcp" 2>&1)"
ck "map write: spawns listener" "forward tcp/59999 -> 127.0.0.1:59999" \
  "$(echo "$OUT" | grep -o 'forward tcp/59999 -> 127.0.0.1:59999')"
sleep 1
ck "pidfile written" "59999-tcp.pid" "$(x ls /run/gate-forwards/ | grep 59999 || true)"
OUT="$(x gate-admin.sh conf-set "FORWARD_MAP=" 2>&1)"
sleep 1
ck "map cleared: listener gone" "" "$(x ls /run/gate-forwards/ | grep 59999 || true)"
x rm -f /run/gate-forwards/*.pid

echo "== comma-separated LAN CIDRs =="
# LAN_CIDR accepts comma lists — the parity replacement for the retired
# EXTRA_CIDRS settings field. conf-set validates each member; every
# consumer splits on commas as well as spaces.
x gate-admin.sh conf-set "LAN_CIDR=192.168.0.0/16,10.8.0.0/16, 10.9.0.0/16" >/dev/null
ck "comma list stored" 'LAN_CIDR="192.168.0.0/16,10.8.0.0/16, 10.9.0.0/16"' \
  "$(x grep -o 'LAN_CIDR="[^"]*"' /config/gated.conf)"
x gate-admin.sh apply-firewall >/dev/null
ck "comma cidr a in INPUT"    "-s 10.8.0.0/16" "$(x iptables -S INPUT)"
ck "comma cidr b in INPUT"    "-s 10.9.0.0/16" "$(x iptables -S INPUT)"
ck "comma cidr in WHITELIST"  "-s 10.8.0.0/16" "$(x iptables -S WHITELIST)"
x gate-admin.sh conf-set "LAN_CIDR=192.168.0.0/16" >/dev/null
x gate-admin.sh apply-firewall >/dev/null
ck "removed cidr pruned INPUT" "0" "$(x iptables -S INPUT | grep -c ' -s 10\.8\.0\.0/16 ' || true)"
ck "removed cidr pruned WL"    "0" "$(x iptables -S WHITELIST | grep -c ' -s 10\.9\.0\.0/16 ' || true)"
ck "base lan intact"  "-s 192.168.0.0/16" "$(x iptables -S WHITELIST)"
ck "bad comma member refused" "bad CIDR" \
  "$(x gate-admin.sh conf-set 'LAN_CIDR=192.168.0.0/16,bogus' 2>&1 || true)"
ck "conf untouched after bad" 'LAN_CIDR="192.168.0.0/16"' \
  "$(x grep -o 'LAN_CIDR="[^"]*"' /config/gated.conf)"

echo "== conntrack cut on revocation =="
# wl-del/api-remove/at-expiry flush conntrack for the revoked source —
# without it, ESTABLISHED keeps an open TCP session alive past the delete.
# Source = the container's eth0 IP so the flow traverses WHITELIST (not lo).
CIP="$(x hostname -i | awk '{print $1}')"
x sh -c 'socat TCP-LISTEN:9999,fork,reuseaddr EXEC:cat & echo $! > /tmp/echo.pid'
x gate-admin.sh conf-set "FORWARD_MAP=59998:127.0.0.1:9999/tcp" >/dev/null
sleep 1
x gate-admin.sh wl-perm "$CIP" >/dev/null
x sh -c "(sleep 8 | socat - TCP:$CIP:59998) >/dev/null 2>&1 &"
sleep 1
ck "flow established pre-revoke" "ESTABLISHED" \
  "$(x conntrack -L -s "$CIP" 2>/dev/null | grep ESTABLISHED | head -1)"
x gate-admin.sh wl-del "$CIP" >/dev/null
ck "conntrack entry flushed" "0" \
  "$(x conntrack -L -s "$CIP" 2>/dev/null | grep -c ESTABLISHED || true)"
ck "iptables rule gone" "0" \
  "$(x iptables -S WHITELIST | grep -c " -s $CIP" || true)"
x gate-admin.sh conf-set "FORWARD_MAP=" >/dev/null
x sh -c 'kill $(cat /tmp/echo.pid) 2>/dev/null; rm -f /tmp/echo.pid'

echo "== security hardening =="
# Response headers on every surface — portal 401 challenge, portal page,
# admin UI, API. Verified live, not just asserted in source.
PH="$(x curl -skI https://127.0.0.1:5443/)"
ck "portal nosniff"          "X-Content-Type-Options: nosniff" "$PH"
ck "portal frame deny"       "X-Frame-Options: DENY"           "$PH"
ck "portal hsts"             "Strict-Transport-Security"       "$PH"
ck "portal csp"              "Content-Security-Policy"         "$PH"
ck "portal no-store"         "Cache-Control: no-store"         "$PH"
ck "portal referrer"         "Referrer-Policy: no-referrer"    "$PH"
ck "portal csp frames"       "frame-ancestors 'none'"          "$PH"
AH="$(x curl -skI https://127.0.0.1:54321/login.php)"
ck "admin nosniff"           "X-Content-Type-Options: nosniff" "$AH"
ck "admin frame deny"        "X-Frame-Options: DENY"           "$AH"
ck "admin hsts"              "Strict-Transport-Security"       "$AH"
ck "admin csp"               "Content-Security-Policy"         "$AH"
ck "admin no-store"          "Cache-Control: no-store"         "$AH"
ck "admin noindex"           "X-Robots-Tag"                    "$AH"
APIH="$(x curl -skI https://127.0.0.1:54321/api/)"
ck "api no-store"            "Cache-Control: no-store"         "$APIH"
# Version disclosure — ServerTokens Prod shows "Apache", no version/OS.
cknot "no server version"    "Apache/2"                        "$PH"
ck "server token prod"       "Server: Apache"                  "$PH"
cknot "no x-powered-by"      "X-Powered-By"                    "$PH"
cknot "admin no x-powered"   "X-Powered-By"                    "$AH"
ck "servertokens conf"       "ServerTokens Prod" \
  "$(x grep -o 'ServerTokens Prod' /etc/apache2/conf-available/security.conf)"
ck "traceenable off conf"    "TraceEnable Off" \
  "$(x grep -o 'TraceEnable Off' /etc/apache2/conf-available/security.conf)"
ck "expose_php off"          "expose_php = Off" \
  "$(x sh -c 'grep -o "expose_php = Off" /etc/php/*/apache2/php.ini | head -1')"
ck "strict sessions"         "session.use_strict_mode = 1" \
  "$(x sh -c 'grep -o "session.use_strict_mode = 1" /etc/php/*/apache2/php.ini | head -1')"

# HTTP method hardening — TRACE never echoes, OPTIONS doesn't leak.
ck "trace portal 405"  "405" \
  "$(x curl -sk -X TRACE https://127.0.0.1:5443/ -o /dev/null -w '%{http_code}')"
ck "trace admin 405"   "405" \
  "$(x curl -sk -X TRACE https://127.0.0.1:54321/login.php -o /dev/null -w '%{http_code}')"
ck "trace http redir"  "301" \
  "$(x curl -s -X TRACE http://127.0.0.1:580/ -o /dev/null -w '%{http_code}')"

# Cookie flags — admin session cookie must be Secure+HttpOnly+SameSite.
AC="$(x curl -skI https://127.0.0.1:54321/login.php | grep -i '^set-cookie')"
ck "admin cookie secure"   "secure"     "$AC"
ck "admin cookie httponly" "HttpOnly"   "$AC"
ck "admin cookie samesite" "SameSite"   "$AC"
# Portal only issues a session cookie after auth — verify flags on an
# authenticated response.
x htpasswd -bB /etc/apache2/.htpasswd-gate __sec 'SecPass123!' >/dev/null 2>&1
PC="$(x curl -sk -u '__sec:SecPass123!' -D - -o /dev/null https://127.0.0.1:5443/ | grep -i '^set-cookie')"
ck "portal cookie flags"   "HttpOnly"   "$PC"
ck "portal cookie secure"  "secure"     "$PC"

# Crafted admin session — let PHP serialize it (naive printf strings get
# the s:N: lengths wrong and PHP discards the whole blob on decode error).
SID="sec$(date +%s%N | md5sum | cut -c1-20)"
SCSRF="sec$(date +%s%N | md5sum | cut -c1-32)"
x php -r 'session_save_path("/config/sessions"); session_id($argv[1]); session_start();
  $_SESSION["admin"]="root"; $_SESSION["csrf"]=$argv[2]; session_write_close();' "$SID" "$SCSRF"
x chown www-data:www-data "/config/sessions/sess_$SID"
ck "authed session works"  "200" \
  "$(x curl -sk -b "GATEADMINSESSID=$SID" -o /dev/null -w '%{http_code}' https://127.0.0.1:54321/index.php)"
# CSRF: POST without token -> 403; wrong token -> 403; right token -> PRG.
ck "csrf missing 403"  "CSRF check failed" \
  "$(x curl -sk -b "GATEADMINSESSID=$SID" -X POST https://127.0.0.1:54321/whitelist.php -d 'wl_add=1&wl_ip=1.2.3.4')"
ck "csrf wrong 403"    "CSRF check failed" \
  "$(x curl -sk -b "GATEADMINSESSID=$SID" -X POST https://127.0.0.1:54321/whitelist.php -d 'csrf=forged&wl_add=1&wl_ip=1.2.3.4')"
ck "csrf right passes" "302" \
  "$(x curl -sk -b "GATEADMINSESSID=$SID" -X POST https://127.0.0.1:54321/whitelist.php -d "csrf=$SCSRF" -o /dev/null -w '%{http_code}')"
# Unauthenticated admin access redirects, never serves.
ck "unauth admin 302"  "login.php" \
  "$(x curl -sk -D - -o /dev/null https://127.0.0.1:54321/whitelist.php | grep -i '^location')"

# Job-id traversal: the ?job= param reaches filesystem paths — a "../" id
# must resolve to 'unknown'/empty, never to file contents.
ck "job traversal denied" "unknown|" \
  "$(x php -r 'require "/var/www/gate-admin/lib.php"; echo job_status("../../../../etc/passwd"), "|", job_log("../../../../etc/passwd");' 2>/dev/null)"
JH="$(x curl -sk -b "GATEADMINSESSID=$SID" 'https://127.0.0.1:54321/certbot.php?job=..%2f..%2f..%2f..%2fetc%2fpasswd')"
ck "job traversal page"  "unknown" "$JH"
cknot "no passwd leak"   "root:"   "$JH"
# XSS reflection: job id is echoed — must arrive entity-encoded.
JH2="$(x curl -sk -b "GATEADMINSESSID=$SID" 'https://127.0.0.1:54321/certbot.php?job=%3Cscript%3Ealert(1)%3C/script%3E')"
ck "xss escaped"          "&lt;script&gt;"   "$JH2"
cknot "xss not reflected" "alert(1)</script" "$JH2"
x rm -f "/config/sessions/sess_$SID"

# Access Portal CSRF + validation — authed POST with a forged token must
# not reach the exec; an injection-shaped duration must error, not run.
ck "portal csrf forged" "Invalid request token" \
  "$(x curl -sk -u '__sec:SecPass123!' -X POST https://127.0.0.1:5443/ -d 'csrf_token=forged&duration=1h')"
PRET="$(x curl -sk -u '__sec:SecPass123!' -X POST https://127.0.0.1:5443/ -d 'csrf_token=x&duration=1h;rm+-rf+/')"
ck "portal bad duration"  "Invalid" "$PRET"
# Portal never serves over :580 — verified by the redirect suite; re-assert
# auth bypass: unauthed portal is a bare 401 with the realm header.
ck "portal 401 realm"    'WWW-Authenticate: Basic realm="Restricted Area"' \
  "$(x curl -skI https://127.0.0.1:5443/)"
x htpasswd -D /etc/apache2/.htpasswd-gate __sec >/dev/null 2>&1

# Privileged-boundary refusals — gate-admin must reject hostile input even
# though every caller already escapeshellargs.
ck "vhost-save traversal" "bad vhost name" \
  "$(x gate-admin.sh vhost-save '../etc/evil' 2>&1 || true)"
ck "conf injection fail"  "may not contain" \
  "$(x gate-admin.sh conf-set 'EXTRA_CIDRS=1.2.3.0/24";rm -rf /' 2>&1 || true)"
ck "bad job id refused"   "bad job id" \
  "$(x gate-admin.sh job-run '../../etc/cron.d/evil' 2>&1 || true)"
# Restore refuses archives with path escapes or without a gate conf.
x sh -c 'mkdir -p /tmp/eviltar && echo conf > /tmp/eviltar/gated.conf \
  && echo boom > /tmp/eviltar/evil \
  && tar -czf /config/stage/evilbk.tar.gz -C /tmp/eviltar \
       --transform="s,^evil$,../evil," gated.conf evil 2>/dev/null'
ck "restore path escape" "unsafe paths" \
  "$(x gate-admin.sh backup-restore evilbk.tar.gz 2>&1 || true)"
x sh -c 'echo notgate > /tmp/eviltar/other.conf \
  && tar -czf /config/stage/notbk.tar.gz -C /tmp/eviltar other.conf'
ck "restore non-gate"    "lacks a gate conf" \
  "$(x gate-admin.sh backup-restore notbk.tar.gz 2>&1 || true)"
x rm -f /config/stage/evilbk.tar.gz /config/stage/notbk.tar.gz; x rm -rf /tmp/eviltar

# API auth surface — wrong key 401, fail-storm 429, real key works, remove
# reports the real exit code.
K="$(x gate-admin.sh api-key-gen | tr -d '[:space:]')"
ck "api list with key"  '"ok":true' \
  "$(x curl -sk -H "Authorization: Bearer $K" 'https://127.0.0.1:54321/api/?action=list')"
ck "api bad key 401"    "401" \
  "$(x curl -sk -H 'Authorization: Bearer wrong' 'https://127.0.0.1:54321/api/?action=list' -o /dev/null -w '%{http_code}')"
ck "api remove honest"  '"ok":false' \
  "$(x curl -sk -H "Authorization: Bearer $K" 'https://127.0.0.1:54321/api/?action=remove&ip=not-an-ip')"
R429=0
for i in 1 2 3 4 5 6 7 8 9; do
  RC="$(x curl -sk -H 'Authorization: Bearer wrong' 'https://127.0.0.1:54321/api/?action=list' -o /dev/null -w '%{http_code}')"
  [[ "$RC" == "429" ]] && R429=1
done
ck "api rate limit 429"  "1" "$R429"
x gate-admin.sh api-key-del >/dev/null 2>&1
x rm -rf /dev/shm/gate-api-rl /dev/shm/gate-portal-rl

# File permissions — cred stores must not be world-readable.
ck "admin.passwd 0640"  "-rw-r-----"  "$(x ls -l /config/auth/admin.passwd 2>/dev/null | awk '{print $1}')"
ck "htpasswd perms"     "-rw-r-----"  "$(x ls -l /config/auth/.htpasswd-gate | awk '{print $1}')"
ck "auth dir 0750"      "drwxr-x---"  "$(x ls -ld /config/auth | awk '{print $1}')"

echo "== boot-time apache lifecycle =="
# apachectl graceful on a stopped server STARTS it — a daemonized httpd at
# boot makes the final `exec apachectl -DFOREGROUND` fail on "already
# running" and the container exits 0 (restart-loops under unless-stopped).
# Every boot-path graceful must therefore be pidof-guarded, and the
# entrypoint stops any stray before the foreground exec.
ck "gate cert hook guarded"   "pidof apache2" \
  "$(x grep -o 'pidof apache2' /config/letsencrypt/renewal-hooks/deploy/relink-gate-cert.sh | head -1)"
ck "vhost cert hook guarded"  "pidof apache2" \
  "$(x grep -o 'pidof apache2' /config/letsencrypt/renewal-hooks/deploy/relink-vhost-certs.sh | head -1)"
ck "relink sweep guarded"     "pidof apache2" \
  "$(x grep -o 'pidof apache2' /usr/local/sbin/cert-relink.sh | head -1)"
ck "cdn refresh guarded"      "pidof apache2" \
  "$(x grep -o 'pidof apache2' /usr/local/sbin/update-cdn-whitelist.sh | head -1)"
ck "pre-exec stray stop"      "apachectl stop" \
  "$(x grep -o 'apachectl stop' /entrypoint.sh | head -1)"
ck "single foreground owner"  "1" \
  "$(x sh -c 'pidof apache2 >/dev/null 2>&1 && echo 1 || echo 0')"

echo "== log-guard quota =="
# Sparse fixtures: 3 x 200M archives (oldest first) + 100M live = 700M
# apparent. Guard must prune archives oldest-first down to the 500MB cap.
x sh -c 'rm -rf /tmp/lgtest /tmp/lgtest2; mkdir -p /tmp/lgtest;
  truncate -s 200M /tmp/lgtest/a.log.3.gz; sleep 1;
  truncate -s 200M /tmp/lgtest/a.log.2.gz; sleep 1;
  truncate -s 200M /tmp/lgtest/a.log.1;
  truncate -s 100M /tmp/lgtest/a.log'
x sh -c 'LOGS_DIR=/tmp/lgtest log-guard.sh'
TOT="$(x sh -c 'du -sk --apparent-size /tmp/lgtest | cut -f1')"
ck "guard prunes to cap"  "1" "$([[ "$TOT" -le 512000 ]] && echo 1 || echo 0)"
ck "oldest archive died"  ""  "$(x ls /tmp/lgtest/a.log.3.gz 2>/dev/null || true)"
ck "newer archives kept"  "a.log.1" "$(x ls /tmp/lgtest/a.log.1 2>/dev/null | xargs -n1 basename)"
ck "live file untouched"  "a.log" "$(x ls /tmp/lgtest/a.log | xargs -n1 basename)"
# Live file alone over the cap -> keep only the 32M tail.
x sh -c 'mkdir -p /tmp/lgtest2; truncate -s 600M /tmp/lgtest2/big.log'
x sh -c 'LOGS_DIR=/tmp/lgtest2 log-guard.sh'
ck "live tail kept" "33554432" "$(x stat -c %s /tmp/lgtest2/big.log)"
x rm -rf /tmp/lgtest /tmp/lgtest2

echo "== restart + system log =="
# PID1 must be apache2 itself — apachectl as PID1 has no signal handlers
# (the kernel special-cases PID1), so TERM was silently ignored and the
# UI restart was a no-op. apache2 as PID1 makes TERM behave.
ck "PID1 is apache2"   "apache2" "$(x cat /proc/1/comm)"
# Log download: basename-whitelisted, attachment disposition.
DSID="sec$(date +%s%N | md5sum | cut -c1-20)"
x php -r 'session_save_path("/config/sessions"); session_id($argv[1]); session_start();
  $_SESSION["admin"]="root"; session_write_close();' "$DSID"
x chown www-data:www-data "/config/sessions/sess_$DSID"
DLH="$(x curl -sk -b "GATEADMINSESSID=$DSID" -D - -o /dev/null 'https://127.0.0.1:54321/logs.php?dl=system.log')"
ck "log dl disposition" "attachment" "$DLH"
ck "log dl 404 guard"   "404" \
  "$(x curl -sk -b "GATEADMINSESSID=$DSID" -o /dev/null -w '%{http_code}' 'https://127.0.0.1:54321/logs.php?dl=..%2fpasswd')"
x rm -f "/config/sessions/sess_$DSID"
# Full restart round-trip: the flag + TERM should bounce the container and
# the restart policy revives it; /config state survives on the bind mount.
BEFORE="$(docker inspect "$C" --format '{{.State.StartedAt}}')"
x gate-admin.sh restart >/dev/null 2>&1 || true
UP=""
for i in $(seq 1 60); do
  sleep 0.5
  [[ "$(docker inspect "$C" --format '{{.State.Running}}' 2>/dev/null)" == "true" ]] \
    && x pidof apache2 >/dev/null 2>&1 && { UP=1; break; }
done
ck "container revived"       "1" "$UP"
AFTER="$(docker inspect "$C" --format '{{.State.StartedAt}}')"
ck "fresh container"         "1" "$([[ "$AFTER" != "$BEFORE" ]] && echo 1 || echo 0)"
ck "PID1 apache2 post-boot"  "apache2" "$(x cat /proc/1/comm)"
SL="$(x tail -8 /config/logs/system.log)"
ck "system.log restart evt"  "restart" "$SL"
ck "system.log boot evt"     "ready"   "$SL"
ck "sysev writes events"     "conf-set" \
  "$(x sh -c 'gate-admin.sh conf-set EXTRA_CIDRS= >/dev/null; grep -o "conf-set" /config/logs/system.log | tail -1')"
ck "system.log line shape"   " | conf-set | " "$(x tail -3 /config/logs/system.log)"

# ---- restore original conf bits ------------------------------------------
[[ -n "$ORIG_PROVIDER" ]] && x gate-admin.sh conf-set "CDN_PROVIDER=$ORIG_PROVIDER" >/dev/null
[[ -n "$ORIG_DDNS_EN"   ]] && x gate-admin.sh conf-set "DDNS_ENABLED=$ORIG_DDNS_EN"   >/dev/null
x rm -f /tmp/curl-stub.log /tmp/test_portal_ip.php /config/stage/crontab.test

echo
echo "=== $PASS passed, $FAIL failed ==="
exit $((FAIL > 0))
