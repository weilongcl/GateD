#!/usr/bin/env bash
# E2E stub for the admin MFA flow + vhost-save persistence fix — runs INSIDE
# the real docker image (admin UI is docker-only):
#   docker build -q -t docker-gate:test -f docker/Dockerfile .
#   docker run -d --name gated-amfa --cap-add NET_ADMIN docker-gate:test sleep infinity
#   docker cp stubs/test_admin_mfa.sh gated-amfa:/e2e.sh && docker exec gated-amfa bash /e2e.sh
set -uo pipefail
FAIL=0
chk(){ if [ "$2" = "$3" ]; then echo "  PASS: $1"; else echo "  FAIL: $1 (want [$2] got [$3])"; FAIL=$((FAIL+1)); fi; }
have(){ grep -q "$2" <<<"$1" && echo "  PASS: $3" || { echo "  FAIL: $3"; FAIL=$((FAIL+1)); }; }
csrf_of(){ tr '\n' ' ' <<<"$1" | grep -o 'value="[a-f0-9]\{64\}"' | head -1 | grep -o '[a-f0-9]\{64\}'; }

echo "=== boot entrypoint (backgrounded) ==="
mkdir -p /config/auth /config/vhosts /config/stage /config/logs /config/sessions
/entrypoint.sh >/tmp/entry.log 2>&1 &
sleep 4
curl -sk -o /dev/null "https://localhost:54321/login.php" && echo "  PASS: admin up" || { echo "  FAIL: admin down"; exit 1; }

A="https://localhost:54321"
J=/tmp/ajar.txt; rm -f $J

echo "=== 1. create admin + login ==="
OUT=$(curl -sk -c $J -b $J "$A/login.php")
CSRF=$(csrf_of "$OUT")
curl -sk -c $J -b $J -o /dev/null \
  -d "csrf=$CSRF&user=rootadmin&pass=adminpass123&pass2=adminpass123" "$A/login.php"
OUT=$(curl -sk -c $J -b $J "$A/settings.php")
have "$OUT" "Admin account" "logged in to settings"
have "$OUT" "Add MFA" "add-mfa button shown"

echo "=== 2. amfa_begin with WRONG password refused ==="
CSRF=$(csrf_of "$OUT")
OUT=$(curl -sk -c $J -b $J -d "csrf=$CSRF&amfa_begin=1&cur_pass=wrong" "$A/settings.php")
have "$OUT" '"ok":false' "wrong password refused"
OUT=$(curl -sk -c $J -b $J -d "csrf=$CSRF&amfa_remove=1&cur_pass=wrong" "$A/settings.php")
have "$OUT" '"ok":false' "remove w/ wrong password refused"

echo "=== 3. amfa_begin -> secret + otpauth uri ==="
OUT=$(curl -sk -c $J -b $J -d "csrf=$CSRF&amfa_begin=1&cur_pass=adminpass123" "$A/settings.php")
have "$OUT" '"ok":true' "begin ok"
have "$OUT" 'GateD%20Admin' "issuer is GateD Admin"
SECRET=$(php -r '$j=json_decode($argv[1],true);echo $j["raw"]??"";' "$OUT")
chk "secret present" 32 "${#SECRET}"

echo "=== 4. confirm with valid code ==="
CODE=$(php -r 'require "/var/www/gated/portal-lib.php";echo totp_at($argv[1],intdiv(time(),30));' "$SECRET")
OUT=$(curl -sk -c $J -b $J -d "csrf=$CSRF&amfa_confirm=1&totp_code=$CODE" "$A/settings.php")
have "$OUT" '"ok":true' "confirm ok"
OUT=$(curl -sk -c $J -b $J "$A/settings.php")
have "$OUT" "Remove MFA" "button flips to Remove"

echo "=== 5. login now requires TOTP ==="
J2=/tmp/ajar2.txt; rm -f $J2
OUT=$(curl -sk -c $J2 -b $J2 "$A/login.php")
CSRF=$(csrf_of "$OUT")
OUT=$(curl -sk -c $J2 -b $J2 -d "csrf=$CSRF&user=rootadmin&pass=adminpass123" "$A/login.php")
have "$OUT" "Verification code" "totp step shown"
# bad code
CSRF2=$(csrf_of "$OUT")
OUT=$(curl -sk -c $J2 -b $J2 -d "csrf=$CSRF2&totp_code=000000" "$A/login.php")
have "$OUT" "Incorrect code" "bad code rejected"
# good code
CODE=$(php -r 'require "/var/www/gated/portal-lib.php";$m=json_decode(file_get_contents("/config/auth/admin.totp"),true);echo totp_at($m["secret"],intdiv(time(),30)+1);')
OUT=$(curl -sk -c $J2 -b $J2 -o /dev/null -w '%{http_code}' -d "csrf=$CSRF2&totp_code=$CODE" "$A/login.php")
chk "totp login -> redirect" "302" "$OUT"
OUT=$(curl -sk -c $J2 -b $J2 "$A/settings.php")
have "$OUT" "Admin account" "logged in after totp"

echo "=== 6. cred change auto-removes MFA ==="
OUT=$(curl -sk -c $J2 -b $J2 "$A/settings.php")
CSRF=$(csrf_of "$OUT")
curl -sk -c $J2 -b $J2 -o /dev/null \
  -d "csrf=$CSRF&acct_change=1&cur_pass=adminpass123&new_user=rootadmin&new_pass=adminpass999&new_pass2=adminpass999" \
  "$A/settings.php"
OUT=$(php -r 'echo file_exists("/config/auth/admin.totp")?"present":"gone";')
chk "admin.totp removed" "gone" "$OUT"

echo "=== 7. login again = password only ==="
J3=/tmp/ajar3.txt; rm -f $J3
OUT=$(curl -sk -c $J3 -b $J3 "$A/login.php")
CSRF=$(csrf_of "$OUT")
RC=$(curl -sk -c $J3 -b $J3 -o /dev/null -w '%{http_code}' \
  -d "csrf=$CSRF&user=rootadmin&pass=adminpass999" "$A/login.php")
chk "no-mfa login -> 302" "302" "$RC"

echo "=== 8. vhost-save: broken conf must NOT persist ==="
cat > /config/stage/broken.test.conf <<'EOF'
<VirtualHost *:5443>
    ServerName broken.test
    ThisIsNotAValidApacheDirective ???
</VirtualHost>
EOF
OUT=$(gate-admin.sh vhost-save broken.test 2>&1 || true)
have "$OUT" "configtest failed" "broken vhost refused"
chk "not persisted" "missing" "$(test -f /config/vhosts/broken.test.conf && echo present || echo missing)"
chk "not enabled" "missing" "$(test -L /etc/apache2/sites-enabled/broken.test.conf && echo present || echo missing)"

echo "=== 9. good vhost saves, broken later save keeps it ==="
cat > /config/stage/good1.test.conf <<EOF
<VirtualHost *:5443>
    ServerName good1.test
    SSLEngine on
    SSLCertificateFile /config/certs/admin.crt
    SSLCertificateKeyFile /config/certs/admin.key
    ProxyPass / https://192.0.2.1:8443/
    ProxyPassReverse / https://192.0.2.1:8443/
</VirtualHost>
EOF
OUT=$(gate-admin.sh vhost-save good1.test 2>&1 || true)
have "$OUT" "enabled" "good vhost enabled"
# now a broken conf under a DIFFERENT name must not evict the good one
cat > /config/stage/broken2.test.conf <<'EOF'
<VirtualHost *:5443>
    ServerName broken2.test
    BogusDirective !!!
</VirtualHost>
EOF
gate-admin.sh vhost-save broken2.test >/dev/null 2>&1 || true
chk "good still enabled" "present" "$(test -L /etc/apache2/sites-enabled/good1.test.conf && echo present || echo missing)"
chk "good still persisted" "present" "$(test -f /config/vhosts/good1.test.conf && echo present || echo missing)"

echo "=== RESULT: $([ $FAIL -eq 0 ] && echo ALL PASS || echo "$FAIL FAILURES") ==="
exit $FAIL
