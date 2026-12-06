#!/usr/bin/env bash
# E2E stub for the Access Portal MFA/reset flows — runs INSIDE a debian:12
# container that already ran install.sh (apache must be started):
#   docker build -q -t cfga-test -f tests/Dockerfile .
#   docker run -d --name gated-e2e --cap-add NET_ADMIN cfga-test sleep infinity
#   docker cp stubs/test_mfa_flow.sh gated-e2e:/e2e.sh && docker exec gated-e2e bash /e2e.sh
set -uo pipefail
FAIL=0
chk(){ if [ "$2" = "$3" ]; then echo "  PASS: $1"; else echo "  FAIL: $1 (want [$2] got [$3])"; FAIL=$((FAIL+1)); fi; }
have(){ grep -q "$2" <<<"$1" && echo "  PASS: $3" || { echo "  FAIL: $3"; FAIL=$((FAIL+1)); }; }

echo "=== install ==="
CFGA_AUTO=1 CFGA_HOSTNAME=gate.test CFGA_USER=alice CFGA_PASS=oldpass123 \
CFGA_IFACE=eth0 CFGA_LAN_CIDR="10.0.0.0/8" CFGA_IPV6=no \
CFGA_DO_FORWARD=no CFGA_ALLOW_PERMANENT=no CFGA_CERTBOT=no CFGA_SAMPLE_VHOST=no \
bash install.sh >/dev/null 2>&1 || { echo "install failed"; exit 1; }
apachectl start 2>/dev/null || service apache2 start >/dev/null 2>&1
sleep 1

B="https://localhost"
J=/tmp/jar.txt; rm -f $J /dev/shm/gate-portal-rl/* /dev/shm/gate-portal-mfa-rl/* 2>/dev/null
# seed attrs: alice must_reset + mfa required, no secret
mkdir -p /config/auth
printf '{"alice":{"mfa":true,"secret":"","must_reset":true,"last_totp":0}}\n' > /config/auth/portal-attrs.json
chown -R www-data:www-data /config/auth

echo "=== 1. login w/ must_reset -> forced pw page ==="
OUT=$(curl -sk -c $J -b $J -u alice:oldpass123 "$B/")
have "$OUT" "Password reset required" "forced pw page renders"
CSRF=$(tr '
' ' ' <<<"$OUT" | grep -o 'value="[a-f0-9]\{64\}"' | head -1 | grep -o '[a-f0-9]\{64\}')
chk "csrf token" 64 "${#CSRF}"

echo "=== 2. forced pw change ==="
curl -sk -c $J -b $J -u alice:oldpass123 -o /dev/null -w '%{http_code} %{redirect_url}' \
  -d "csrf_token=$CSRF&action=pw_change&cur_pass=oldpass123&new_pass=newpass456&new_pass2=newpass456" "$B/" > /tmp/rc.txt
cat /tmp/rc.txt; echo
htpasswd -vb /etc/apache2/.htpasswd-gate alice newpass456 >/dev/null 2>&1 && echo "  PASS: new password works" || { echo "  FAIL: new password"; FAIL=$((FAIL+1)); }

# The browser keeps re-sending the OLD credentials after a self-change —
# the pw_prev grace must carry this session through instead of 401ing.
echo "=== 2b. same session, stale creds -> grace ==="
OUT=$(curl -sk -c $J -b $J -u alice:oldpass123 "$B/")
have "$OUT" "Set up MFA" "grace: stale creds still reach mfa step"
# A stale credential without the session must still 401.
RC=$(curl -sk -o /dev/null -w '%{http_code}' -u alice:oldpass123 "$B/")
chk "stale creds, no session -> 401" "401" "$RC"

echo "=== 3. forced MFA enroll page (no cancel) ==="
OUT=$(curl -sk -c $J -b $J -u alice:newpass456 "$B/")
have "$OUT" "Set up MFA" "mfa enroll step shown"
have "$OUT" "qrBox" "QR container rendered"
SECRET=$(grep -o 'secret=[A-Z2-7]*' <<<"$OUT" | head -1 | cut -d= -f2)
chk "secret in page" 32 "${#SECRET}"
CSRF=$(tr '
' ' ' <<<"$OUT" | grep -o 'value="[a-f0-9]\{64\}"' | head -1 | grep -o '[a-f0-9]\{64\}')

echo "=== 4. enroll w/ valid TOTP ==="
CODE=$(php -r 'require "/var/www/gated/portal-lib.php"; echo totp_at($argv[1], intdiv(time(),30));' "$SECRET")
RC=$(curl -sk -c $J -b $J -u alice:newpass456 -o /dev/null -w '%{http_code}' \
  -d "csrf_token=$CSRF&action=mfa_enroll&totp_code=$CODE" "$B/")
chk "enroll -> redirect" "302" "$RC"
php -r '$a=json_decode(file_get_contents("/config/auth/portal-attrs.json"),true);exit($a["alice"]["secret"]!=="" && !$a["alice"]["must_reset"]?0:1);' \
  && echo "  PASS: secret saved + must_reset cleared" || { echo "  FAIL: attrs state"; FAIL=$((FAIL+1)); }

echo "=== 5. portal page + tabs ==="
OUT=$(curl -sk -c $J -b $J -u alice:newpass456 "$B/")
have "$OUT" "Your detected IP" "portal renders"
have "$OUT" "pwOpen" "Reset password tab"
have "$OUT" "mfa.php" "Manage MFA tab (mfa enabled)"

echo "=== 6. fresh session requires TOTP ==="
J2=/tmp/jar2.txt; rm -f $J2
OUT=$(curl -sk -c $J2 -b $J2 -u alice:newpass456 "$B/")
have "$OUT" "Verification code" "totp gate shown"
# The enrolled secret must not be reachable with the password alone —
# mfa.php bounces unverified sessions back through the TOTP gate.
RC=$(curl -sk -c $J2 -b $J2 -u alice:newpass456 -o /dev/null -w '%{http_code} %{redirect_url}' "$B/mfa.php")
have "$RC" "302.*index.php" "mfa.php before totp -> redirect"
CSRF=$(tr '
' ' ' <<<"$OUT" | grep -o 'value="[a-f0-9]\{64\}"' | head -1 | grep -o '[a-f0-9]\{64\}')
SECRET2=$(php -r '$a=json_decode(file_get_contents("/config/auth/portal-attrs.json"),true);echo $a["alice"]["secret"];')
chk "secrets match" "$SECRET" "$SECRET2"
# enrollment already consumed this window's code — a replay must be refused
CODE=$(php -r 'require "/var/www/gated/portal-lib.php"; echo totp_at($argv[1], intdiv(time(),30));' "$SECRET2")
OUT=$(curl -sk -c $J2 -b $J2 -u alice:newpass456 -d "csrf_token=$CSRF&action=mfa_verify&totp_code=$CODE" "$B/")
have "$OUT" "Incorrect code" "same-window replay rejected"
CSRF=$(tr '
' ' ' <<<"$(curl -sk -c $J2 -b $J2 -u alice:newpass456 "$B/")" | grep -o 'value="[a-f0-9]\{64\}"' | head -1 | grep -o '[a-f0-9]\{64\}')
CODE=$(php -r 'require "/var/www/gated/portal-lib.php"; echo totp_at($argv[1], intdiv(time(),30)+1);' "$SECRET2")
RC=$(curl -sk -c $J2 -b $J2 -u alice:newpass456 -o /dev/null -w '%{http_code}' \
  -d "csrf_token=$CSRF&action=mfa_verify&totp_code=$CODE" "$B/")
chk "totp verify next window -> redirect" "302" "$RC"
OUT=$(curl -sk -c $J2 -b $J2 -u alice:newpass456 "$B/")
have "$OUT" "Your detected IP" "portal after totp"

echo "=== 7. mfa.php manage page ==="
OUT=$(curl -sk -c $J2 -b $J2 -u alice:newpass456 "$B/mfa.php")
have "$OUT" "Manage MFA" "mfa page renders"
have "$OUT" "Reset MFA" "reset button present"
have "$OUT" "qrBox" "QR on manage page"

echo "=== 8. mfa reset rotates secret ==="
CSRF=$(tr '
' ' ' <<<"$OUT" | grep -o 'value="[a-f0-9]\{64\}"' | head -1 | grep -o '[a-f0-9]\{64\}')
RC=$(curl -sk -c $J2 -b $J2 -u alice:newpass456 -o /dev/null -w '%{http_code}' \
  -d "csrf_token=$CSRF&mfa_reset=1" "$B/mfa.php")
chk "reset -> redirect" "302" "$RC"
SECRET3=$(php -r '$a=json_decode(file_get_contents("/config/auth/portal-attrs.json"),true);echo $a["alice"]["secret"];')
[ "$SECRET2" != "$SECRET3" ] && [ -n "$SECRET3" ] && echo "  PASS: secret rotated" || { echo "  FAIL: secret not rotated"; FAIL=$((FAIL+1)); }

echo "=== 9. self-service password change via modal action ==="
CSRF=$(tr '
' ' ' <<<"$OUT" | grep -o 'value="[a-f0-9]\{64\}"' | head -1 | grep -o '[a-f0-9]\{64\}')
curl -sk -c $J2 -b $J2 -u alice:newpass456 -o /dev/null \
  -d "csrf_token=$CSRF&action=pw_change&cur_pass=newpass456&new_pass=finalpass99&new_pass2=finalpass99" "$B/"
htpasswd -vb /etc/apache2/.htpasswd-gate alice finalpass99 >/dev/null 2>&1 \
  && echo "  PASS: self-service pw change" || { echo "  FAIL: self-service pw"; FAIL=$((FAIL+1)); }

echo "=== 10. bad TOTP rejected ==="
J3=/tmp/jar3.txt; rm -f $J3
OUT=$(curl -sk -c $J3 -b $J3 -u alice:finalpass99 "$B/")
CSRF=$(tr '
' ' ' <<<"$OUT" | grep -o 'value="[a-f0-9]\{64\}"' | head -1 | grep -o '[a-f0-9]\{64\}')
OUT=$(curl -sk -c $J3 -b $J3 -u alice:finalpass99 \
  -d "csrf_token=$CSRF&action=mfa_verify&totp_code=000000" "$B/")
have "$OUT" "Incorrect code" "bad code rejected"

echo "=== RESULT: $([ $FAIL -eq 0 ] && echo ALL PASS || echo "$FAIL FAILURES") ==="
exit $FAIL
