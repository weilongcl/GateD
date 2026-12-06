#!/usr/bin/env bash
# test-inside.sh — runs INSIDE the debian:12 test container.
# Drives install.sh non-interactively via CFGA_* env, then asserts the
# installed state: files, config, sudoers, crontab, live iptables rules.
set -uo pipefail

FAIL=0
pass() { echo "  PASS: $*"; }
fail() { echo "  FAIL: $*"; FAIL=$((FAIL+1)); }
assert() { # assert <desc> <cmd...>
  local desc="$1"; shift
  "$@" >/dev/null 2>&1 && pass "$desc" || fail "$desc"
}

# IPv6 support in the container kernel decides the IPV6 answer.
V6=no
/usr/sbin/ip6tables -L -n >/dev/null 2>&1 && V6=yes
echo "=== Container v6 support: $V6 ==="

echo "=== Running install.sh (non-interactive) ==="
CFGA_AUTO=1 \
CFGA_HOSTNAME=gate.example.test \
CFGA_USER=testuser \
CFGA_PASS=testpass123 \
CFGA_IFACE=eth0 \
CFGA_LAN_CIDR="10.10.0.0/16,10.20.30.0/24" \
CFGA_IPV6="$V6" \
CFGA_DO_FORWARD=yes \
CFGA_FORWARDS="10.99.99.99:6690,10.99.99.98:5510" \
CFGA_ALLOW_PERMANENT=yes \
CFGA_CERTBOT=no \
CFGA_SAMPLE_VHOST=yes \
CFGA_PROXY_HOST=app.example.test \
CFGA_BACKEND=http://10.99.99.99:8080 \
bash install.sh || fail "install.sh exited nonzero"

echo "=== Assertions ==="

# --- deployed files
assert "config written"            test -f /etc/gated.conf
assert "gate hostname in conf"     grep -q 'gate.example.test' /etc/gated.conf
assert "index.php deployed"        test -f /var/www/gated/index.php
assert "index.php php -l"          php -l /var/www/gated/index.php
assert "mfa.php deployed"          test -f /var/www/gated/mfa.php
assert "mfa.php php -l"            php -l /var/www/gated/mfa.php
assert "qrcode.js deployed"        test -f /var/www/gated/assets/qrcode.js
assert "portal-lib deployed"       test -f /var/www/gated/portal-lib.php
assert "portal-lib php -l"         php -l /var/www/gated/portal-lib.php
assert "auth dir www-data"         test "$(stat -c %U /config/auth)" = "www-data"
assert "gate-api deployed"         test -f /var/www/gate-api/index.php
assert "ip-whitelist executable"   test -x /usr/local/sbin/ip-whitelist.sh
assert "state dir exists"          test -d /var/lib/gated
assert "config state dir"          test -d /config/state
assert "config logs dir"           test -d /config/logs
assert "conntrack present"         command -v conntrack
assert "ddns-update installed"     test -x /usr/local/sbin/ddns-update.sh
assert "cert-relink installed"     test -x /usr/local/sbin/cert-relink.sh
assert "security-update installed" test -x /usr/local/sbin/security-update.sh
assert "legacy update alias"       test -L /usr/local/sbin/update-cloudflare-whitelist.sh
assert "remoteip stub installed"   test -f /etc/apache2/conf-enabled/00-cdn-remoteip.conf
assert "api alias conf installed"  test -f /etc/apache2/conf-available/gate-api.conf

# --- sudoers
assert "sudoers exists"            test -f /etc/sudoers.d/ip-whitelist
assert "sudoers visudo valid"      visudo -cf /etc/sudoers.d/ip-whitelist

# --- cron
assert "cron @reboot entry"        bash -c 'crontab -l | grep -q "@reboot /usr/local/sbin/setup-whitelist-firewall.sh"'
assert "cron renewal merged line"  bash -c 'crontab -l | grep -q "0 5 \* \* 0"'
assert "cron CF update after end"  bash -c 'crontab -l | grep "maint-mode.sh end" | grep -q "update-cdn-whitelist.sh"'
assert "cron relink in renewal"    bash -c 'crontab -l | grep "certbot renew" | grep -q "cert-relink.sh"'
assert "cron daily cert-relink"    bash -c 'crontab -l | grep -q "35 5 \* \* \* /usr/local/sbin/cert-relink.sh"'

# --- cert fallback + relink plumbing
assert "gate cert symlink"         test -L /config/certs/gate.crt
assert "gate cert resolves"        test -f /config/certs/gate.crt
assert "letsencrypt shared"        bash -c 'test "$(readlink /etc/letsencrypt)" = /config/letsencrypt'
assert "gate relink hook"          test -x /config/letsencrypt/renewal-hooks/deploy/relink-gate-cert.sh

# --- vhost
assert "gate vhost rendered"       bash -c 'grep -q "ServerName gate.example.test" /etc/apache2/sites-available/gated.conf'
assert "gate site enabled"         test -L /etc/apache2/sites-enabled/gated.conf
assert "000-default disabled"      bash -c '! test -e /etc/apache2/sites-enabled/000-default.conf'
assert "default-ssl disabled"      bash -c '! test -e /etc/apache2/sites-enabled/default-ssl.conf'
assert "servertokens prod"         grep -q 'ServerTokens Prod' /etc/apache2/conf-available/security.conf
assert "serversignature off"       grep -q 'ServerSignature Off' /etc/apache2/conf-available/security.conf
assert "traceenable off"           grep -q 'TraceEnable Off' /etc/apache2/conf-available/security.conf
assert "expose_php off"            grep -q 'expose_php = Off' /etc/php/*/apache2/php.ini

# --- restart + system log
assert "restart systemd branch"    grep -q 'systemctl restart apache2' /usr/local/sbin/gate-admin.sh
assert "restart logs event"        grep -q 'sysev restart' /usr/local/sbin/gate-admin.sh
assert "sysev writer present"      grep -q 'logs/system.log' /usr/local/sbin/gate-admin.sh
assert "wl-expire installed"       test -x /usr/local/sbin/wl-expire.sh
assert "expiry audit line"         grep -q 'system | expire' /usr/local/sbin/wl-expire.sh
assert "at job uses helper"        grep -q 'wl-expire.sh' /usr/local/sbin/ip-whitelist.sh

# --- portal assets are local (no CDN fetches)
assert "bootstrap vendored"        test -f /var/www/gated/assets/bootstrap.min.css
assert "fonts css vendored"        test -f /var/www/gated/assets/fonts.css
assert "woff2 vendored"            bash -c 'ls /var/www/gated/assets/fonts/*.woff2 | grep -q .'
assert "portal links local"        grep -q 'assets/bootstrap.min.css' /var/www/gated/index.php
assert "portal no cdn refs"        bash -c '! grep -q "cdn.jsdelivr\|fonts.googleapis" /var/www/gated/index.php'
assert "strict sessions"           grep -q 'session.use_strict_mode = 1' /etc/php/*/apache2/php.ini
assert "proxy vhost rendered"      bash -c 'grep -q "ServerName app.example.test" /etc/apache2/sites-available/app-example-test.conf'
assert "proxy vhost no placeholders" bash -c '! grep -q "@.*@" /etc/apache2/sites-available/app-example-test.conf'
assert "proxy listens on :80"      bash -c 'grep -q "VirtualHost \*:80" /etc/apache2/sites-available/app-example-test.conf'
assert "proxy :443 ssl block"      bash -c 'grep -q "VirtualHost \*:443" /etc/apache2/sites-available/app-example-test.conf'
assert "proxy :80 only redirects"  bash -c 'grep -q "Redirect permanent / https://app.example.test/" /etc/apache2/sites-available/app-example-test.conf'
assert "acme webroot deployed"     test -d /var/www/acme-challenge
assert "gate :80 redirects https"  bash -c 'grep -q "RedirectMatch.*https" /etc/apache2/sites-available/gated.conf'
assert "htpasswd exists"           test -f /etc/apache2/.htpasswd-gate
assert "ALLOW_PERMANENT in conf"   grep -q 'ALLOW_PERMANENT="yes"' /etc/gated.conf
assert "CDN_PROVIDER in conf"      grep -q 'CDN_PROVIDER="cloudflare"' /etc/gated.conf
assert "no EXTRA_CIDRS in conf"    bash -c '! grep -q "^EXTRA_CIDRS=" /etc/gated.conf'

# Render the real page under php -r: ?permanent=1 reveals the radio only
# when the conf toggle is on.
PHP_EVAL='$_GET["permanent"]="1"; $_SERVER["REMOTE_ADDR"]="203.0.113.7"; $_SERVER["PHP_AUTH_USER"]="testuser"; $_SERVER["PHP_AUTH_PW"]="testpass123"; include "/var/www/gated/index.php";'
HTML_ON="$(php -d display_errors=0 -r "$PHP_EVAL" 2>/dev/null)"
[[ "$HTML_ON" == *'value="permanent"'* ]] \
  && pass "permanent radio rendered when enabled" || fail "permanent radio missing despite enable"
sed -i 's/^ALLOW_PERMANENT=.*/ALLOW_PERMANENT="no"/' /etc/gated.conf
HTML_OFF="$(php -d display_errors=0 -r "$PHP_EVAL" 2>/dev/null)"
[[ "$HTML_OFF" != *'value="permanent"'* ]] \
  && pass "permanent radio suppressed when disabled" || fail "permanent rendered despite disable"
sed -i 's/^ALLOW_PERMANENT=.*/ALLOW_PERMANENT="yes"/' /etc/gated.conf

# --- firewall + whitelist behaviour (needs NET_ADMIN)
if /usr/sbin/iptables -nL WHITELIST >/dev/null 2>&1; then
  assert "INPUT policy is DROP"    bash -c '/usr/sbin/iptables -S INPUT | grep -q "^-P INPUT DROP"'
  assert "WHITELIST jump in INPUT" bash -c '/usr/sbin/iptables -S INPUT | grep -q " -j WHITELIST"'
  LANCIDR="$(grep -oP 'LAN_CIDR="\K[^",]+' /etc/gated.conf | head -1)"
  assert "LAN CIDR in WHITELIST"   bash -c "/usr/sbin/iptables -S WHITELIST | grep -q \" -s $LANCIDR\""
  assert "comma member in WHITELIST" bash -c '/usr/sbin/iptables -S WHITELIST | grep -q " -s 10.20.30.0/24"'
  assert "CDN rules tagged"        bash -c '/usr/sbin/iptables -S INPUT | grep -q "CDN-HTTP-HTTPS"'

  /usr/local/sbin/ip-whitelist.sh add 203.0.113.10 "1 hour" >/dev/null
  assert "add inserts v4 rule"     bash -c '/usr/sbin/iptables -S WHITELIST | grep -q " -s 203.0.113.10/32"'
  assert "timed rule persisted"    bash -c 'grep -q "^203.0.113.10/32|" /var/lib/gated/timed.list'
  assert "expiry epoch in future"  bash -c 'e=$(grep -oP "^203.0.113.10/32\|\K[0-9]+" /var/lib/gated/timed.list); [ "$e" -gt "$(date +%s)" ]'
  # reboot simulation: flush chain, re-run setup, rule + reschedule return
  /usr/sbin/iptables -F WHITELIST
  /usr/local/sbin/setup-whitelist-firewall.sh >/dev/null 2>&1
  assert "timed rule replayed"     bash -c '/usr/sbin/iptables -S WHITELIST | grep -q " -s 203.0.113.10/32"'

  /usr/local/sbin/ip-whitelist.sh permanent 203.0.113.20 >/dev/null
  assert "permanent rule live"     bash -c '/usr/sbin/iptables -S WHITELIST | grep -q "permanent-whitelist-203.0.113.20/32"'
  assert "permanent persisted"     bash -c 'grep -qx "203.0.113.20/32" /var/lib/gated/permanent.list'

  /usr/local/sbin/ip-whitelist.sh remove 203.0.113.20/32 >/dev/null
  assert "remove deletes rule"     bash -c '! /usr/sbin/iptables -S WHITELIST | grep -q "203.0.113.20"'
  assert "permanent file cleaned"  bash -c '! grep -q "203.0.113.20" /var/lib/gated/permanent.list'

  OUT="$(/usr/local/sbin/ip-whitelist.sh remove 203.0.113.254 2>&1)"
  [[ "$OUT" == *"No rules found"* ]] && pass "remove nonexistent is idempotent" || fail "remove nonexistent output: $OUT"

  # idempotent re-run of the firewall builder
  /usr/local/sbin/setup-whitelist-firewall.sh >/dev/null 2>&1 \
    && pass "firewall re-run clean" || fail "firewall re-run nonzero"

  # www-data -> sudo path (the whole point of the gate)
  OUT2="$(sudo -u www-data sudo -n /usr/local/sbin/ip-whitelist.sh remove 203.0.113.253 2>&1)"
  [[ "$OUT2" == *"No rules found"* || "$OUT2" == *"Removed"* ]] \
    && pass "www-data sudo -> ip-whitelist" || fail "www-data sudo denied: $OUT2"

  # update-config.sh: ports + protected LAN removal
  assert "FORWARD_MAP in conf"     bash -c 'grep -q "FORWARD_MAP=\"10.99.99.99:6690,10.99.99.98:5510\"" /etc/gated.conf'
  /usr/local/sbin/update-config.sh port add 10.99.99.97:7000 >/dev/null
  assert "port add updates conf"   bash -c 'grep -q "10.99.99.97:7000" /etc/gated.conf'
  /usr/local/sbin/update-config.sh port add 10.77.77.77:6690 >/dev/null
  assert "port add retargets port" bash -c 'grep -oP "FORWARD_MAP=\"\K[^\"]+" /etc/gated.conf | grep -q "10.77.77.77:6690"'
  /usr/local/sbin/update-config.sh port remove 7000 >/dev/null
  assert "port remove updates conf" bash -c '! grep -oP "FORWARD_MAP=\"\K[^\"]+" /etc/gated.conf | grep -q ":7000"'

  # listen:ip:port triples (external renumbering) + reserved-port denial
  /usr/local/sbin/update-config.sh port add 56690:10.99.99.96:6690 >/dev/null
  assert "triple listen:ip:port add" bash -c 'grep -q "56690:10.99.99.96:6690" /etc/gated.conf'
  OUT5="$(/usr/local/sbin/update-config.sh port add 10.0.0.1:54321 2>&1)"; RC5=$?
  { [[ $RC5 -ne 0 ]] && [[ "$OUT5" == *"reserved"* ]]; } \
    && pass "admin port 54321 refused" || fail "54321 not refused: rc=$RC5 $OUT5"
  /usr/local/sbin/update-config.sh port remove 56690 >/dev/null
  assert "triple removed by listen"  bash -c '! grep -oP "FORWARD_MAP=\"\K[^\"]+" /etc/gated.conf | grep -q "56690"'

  # gate-admin.sh: validated conf writes, denylist enforcement
  assert "gate-admin conf-set ok"    /usr/local/sbin/gate-admin.sh conf-set EXTRA_CIDRS=10.99.99.0/24
  assert "conf value landed"         bash -c 'grep -q "EXTRA_CIDRS=\"10.99.99.0/24\"" /etc/gated.conf'
  OUT6="$(/usr/local/sbin/gate-admin.sh conf-set EVIL_KEY=x 2>&1)"; RC6=$?
  { [[ $RC6 -ne 0 ]] && [[ "$OUT6" == *"not editable"* ]]; } \
    && pass "unknown conf key refused" || fail "EVIL_KEY accepted: rc=$RC6 $OUT6"
  /usr/local/sbin/gate-admin.sh conf-set FORWARD_MAP=10.0.0.1:54321 >/dev/null 2>&1; RC7=$?
  [[ $RC7 -ne 0 ]] && pass "conf-set 54321 refused" || fail "conf-set accepted 54321"
  assert "conf-set triple ok"        /usr/local/sbin/gate-admin.sh conf-set FORWARD_MAP=56690:10.1.2.3:6690

  /usr/local/sbin/update-config.sh ip add 10.55.66.0/24 >/dev/null
  assert "ip add whitelists CIDR"  bash -c '/usr/sbin/iptables -S WHITELIST | grep -q " -s 10.55.66.0/24"'
  OUT4="$(/usr/local/sbin/update-config.sh ip remove "$LANCIDR" 2>&1)"; RC4=$?
  { [[ $RC4 -ne 0 ]] && [[ "$OUT4" == *"Refusing"* ]]; } \
    && pass "LAN /16 removal blocked" || fail "LAN removal not blocked: rc=$RC4 $OUT4"
  assert "LAN rule survives"       bash -c "/usr/sbin/iptables -S WHITELIST | grep -q \" -s $LANCIDR\""
  /usr/local/sbin/update-config.sh ip remove 10.55.66.0/24 >/dev/null
  assert "ip remove works"         bash -c '! /usr/sbin/iptables -S WHITELIST | grep -q "10.55.66.0"'

  if [[ "$V6" == "yes" ]]; then
    /usr/local/sbin/ip-whitelist.sh add 2001:db8::dead "1 hour" >/dev/null
    assert "v6 add works"          bash -c '/usr/sbin/ip6tables -S WHITELIST | grep -q "2001:db8::dead/128"'
    assert "v6 INPUT DROP"         bash -c '/usr/sbin/ip6tables -S INPUT | grep -q "^-P INPUT DROP"'
    assert "icmpv6 allowed"        bash -c '/usr/sbin/ip6tables -S INPUT | grep -qE "icmpv6|ipv6-icmp"'
    /usr/local/sbin/ip-whitelist.sh remove 2001:db8::dead >/dev/null
  else
    OUT3="$(/usr/local/sbin/ip-whitelist.sh add 2001:db8::1 '1 hour' 2>&1)"; RC=$?
    { [[ $RC -ne 0 ]] && [[ "$OUT3" == *"IPV6_ENABLED"* ]]; } \
      && pass "v6 rejected when disabled" || fail "v6 handling: rc=$RC out=$OUT3"
  fi
else
  echo "  SKIP: iptables unavailable (no NET_ADMIN) — firewall asserts skipped"
fi

# --- installer idempotency
echo "=== Re-running install.sh (idempotency) ==="
CFGA_AUTO=0 CFGA_HOSTNAME=gate.example.test CFGA_USER=testuser CFGA_PASS=x \
CFGA_IFACE=eth0 CFGA_IPV6="$V6" CFGA_DO_FORWARD=no CFGA_CERTBOT=no \
CFGA_SAMPLE_VHOST=no bash install.sh >/dev/null 2>&1 \
  && pass "second install run" || fail "second install run"

COUNT="$(crontab -l | grep -c 'setup-whitelist-firewall.sh' || true)"
[[ "$COUNT" == "1" ]] && pass "no duplicate cron entries" || fail "cron count=$COUNT"

echo
if [[ "$FAIL" -eq 0 ]]; then echo "ALL CONTAINER TESTS PASSED"; else echo "$FAIL TEST(S) FAILED"; fi
exit "$FAIL"
