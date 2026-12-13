#!/usr/bin/env bash
# install.sh — interactive installer for gated.
#
# Sets up a self-service IP whitelist gate: a small Apache/PHP page (behind
# HTTP basic auth, reachable only from Cloudflare edge IPs) lets visitors
# temporarily whitelist their own IP; whitelisted sources can then reach
# forwarded TCP services (e.g. a NAS) that are otherwise dropped by iptables.
#
# Debian-family only. Run as root. All prompts can be pre-answered via
# CFGA_* environment variables (see INSTALL.md / tests for the list).
set -euo pipefail

PKG_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
FILES="$PKG_DIR/files"

CONF="/etc/gated.conf"
SBIN="/usr/local/sbin"
DOCROOT="/var/www/gated"
STATE_DIR="/var/lib/gated"
SUDOERS="/etc/sudoers.d/ip-whitelist"
HTPASSWD="/etc/apache2/.htpasswd-gate"

log()  { printf '\n==> %s\n' "$*"; }
warn() { printf 'WARNING: %s\n' "$*" >&2; }
die()  { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

# ---------------------------------------------------------------- prompts
# prompt <VAR> <question> [default]  — env value wins, else ask.
prompt() {
  local var="$1" text="$2" def="${3:-}"
  if [[ -n "${!var:-}" ]]; then return 0; fi
  if [[ "${CFGA_AUTO:-0}" == "1" ]]; then
    printf -v "$var" '%s' "$def"
    return 0
  fi
  local ans=""
  read -r -p "$text [$def]: " ans || true   # EOF (piped stdin) → keep default
  printf -v "$var" '%s' "${ans:-$def}"
}

prompt_secret() {
  local var="$1" text="$2"
  if [[ -n "${!var:-}" ]]; then return 0; fi
  local ans=""
  read -r -s -p "$text: " ans || true
  echo
  printf -v "$var" '%s' "$ans"
}

prompt_yn() { # prompt_yn <VAR> <question> <default y|n>
  local var="$1" text="$2" def="$3"
  if [[ -n "${!var:-}" ]]; then return 0; fi
  if [[ "${CFGA_AUTO:-0}" == "1" ]]; then
    printf -v "$var" '%s' "$def"
    return 0
  fi
  local ans=""
  read -r -p "$text [${def}]: " ans || true
  ans="${ans:-$def}"
  [[ "$ans" =~ ^[Yy] ]] && printf -v "$var" 'yes' || printf -v "$var" 'no'
}

systemd_ok() { [[ -d /run/systemd/system ]] && command -v systemctl >/dev/null 2>&1; }

# --------------------------------------------------------------- preflight
[[ "$(id -u)" -eq 0 ]] || die "Run as root: sudo bash $0"

[[ -f /etc/os-release ]] || die "Cannot detect OS (/etc/os-release missing)"
# shellcheck disable=SC1091
. /etc/os-release
if [[ "${ID:-}" != "debian" && "${ID:-}" != "ubuntu" && "${ID_LIKE:-}" != *debian* ]]; then
  die "Debian-family only (detected: ${ID:-unknown}). Port apt/apache2 steps to your distro manually."
fi

command -v apt-get  >/dev/null || die "apt-get not found"
command -v iptables >/dev/null || die "iptables not found"

systemd_ok || warn "systemd is not running (container?) — service enable/restart steps will be skipped."

log "Preflight OK — ${PRETTY_NAME:-$ID}"

# ------------------------------------------------------------------ gather
log "Configuration"

prompt CFGA_HOSTNAME "Gate hostname (e.g. gate.example.com)"
[[ "$CFGA_HOSTNAME" =~ ^[a-zA-Z0-9]([a-zA-Z0-9.-]*[a-zA-Z0-9])?$ ]] \
  || die "Invalid hostname: $CFGA_HOSTNAME"

prompt CFGA_USER "Basic-auth username for the gate" "gate"
CFGA_USER="${CFGA_USER,,}"   # usernames are canonical lowercase
prompt_secret CFGA_PASS "Basic-auth password for '$CFGA_USER'"
[[ -n "$CFGA_PASS" ]] || die "Password may not be empty"

prompt_yn CFGA_ALLOW_PERMANENT "Enable hidden ?permanent=1 admin option (no-expiry whitelist entries)?" "n"

# LAN interface → default whitelist CIDR (first two octets + /16)
DEFAULT_IFACE="$(ip route show default 2>/dev/null | awk '{print $5; exit}')"
prompt CFGA_IFACE "LAN interface" "$DEFAULT_IFACE"
[[ -n "$CFGA_IFACE" ]] || die "No LAN interface provided"

LAN_IP="$(ip -4 -o addr show dev "$CFGA_IFACE" 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | head -1)"
[[ -n "$LAN_IP" ]] || die "Could not determine IPv4 address on $CFGA_IFACE"

DERIVED_CIDR="$(echo "$LAN_IP" | awk -F. '{print $1"."$2".0.0/16"}')"
prompt CFGA_LAN_CIDR "LAN whitelist CIDR(s) — comma-separated list OK" "$DERIVED_CIDR"
IFS=',' read -ra LANMEMBERS <<< "$CFGA_LAN_CIDR"
for m in "${LANMEMBERS[@]}"; do
  m="${m// /}"
  [[ "$m" =~ ^(10\.|172\.(1[6-9]|2[0-9]|3[01])\.|192\.168\.) ]] \
    || warn "$m is not an RFC1918 private range — double-check it."
done

# IPv6
HAS_V6="no"
ip -6 addr show scope global 2>/dev/null | grep -q inet6 && HAS_V6="yes"
if [[ "$HAS_V6" == "yes" ]]; then
  prompt_yn CFGA_IPV6 "Global IPv6 detected — mirror the lockdown in ip6tables?" "y"
else
  CFGA_IPV6="${CFGA_IPV6:-no}"
fi

# TCP passthrough (optional) — ip:port pairs so each port can target a
# different backend. HTTP-capable services should use proxy vhosts instead.
prompt_yn CFGA_DO_FORWARD "Forward raw TCP ports to backends? (HTTP services should use proxy vhosts instead)" "n"
CFGA_FORWARDS="${CFGA_FORWARDS:-}"
if [[ "$CFGA_DO_FORWARD" == "yes" ]]; then
  prompt CFGA_FORWARDS "Forwards as ip:port pairs (comma-separated, e.g. 192.168.1.254:6690,192.168.1.254:5510)"
  [[ -n "$CFGA_FORWARDS" ]] || die "No ip:port forwards provided"
  # Validate each pair (listen == port for pairs; triples listen:ip:port)
  IFS=',' read -ra FPAIRS <<< "$CFGA_FORWARDS"
  for pair in "${FPAIRS[@]}"; do
    if [[ "$pair" =~ ^([0-9]+):(.+):([0-9]+)$ ]]; then
      P="${BASH_REMATCH[1]}"
    elif [[ "$pair" =~ ^(.+):([0-9]+)$ ]]; then
      P="${BASH_REMATCH[2]}"
    else
      die "Invalid ip:port pair: $pair"
    fi
    [[ "$P" -ge 1 && "$P" -le 65535 ]] || die "Invalid port in: $pair"
    [[ "$P" == "54321" ]] && die "Port 54321 is reserved for the admin UI"
    case "$P" in 80|443) echo "WARNING: forwarding port $P will break the gate's own listener" ;; esac
  done
fi

# TLS
prompt_yn CFGA_CERTBOT "Issue a Let's Encrypt cert now? (needs DNS + port 80 already forwarded)" "n"
if [[ "$CFGA_CERTBOT" == "yes" ]]; then
  prompt CFGA_EMAIL "Let's Encrypt email (blank = no email)" ""
fi

# Sample reverse-proxy vhost (optional)
prompt_yn CFGA_SAMPLE_VHOST "Create a sample reverse-proxy vhost too?" "n"
if [[ "$CFGA_SAMPLE_VHOST" == "yes" ]]; then
  prompt CFGA_PROXY_HOST "Proxy vhost hostname (e.g. app.example.com)"
  prompt CFGA_BACKEND "Backend URL (e.g. http://192.168.1.50:8080)"
fi

# ---------------------------------------------------------------- packages
log "Installing packages"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y \
  apache2 libapache2-mod-php socat at curl iptables python3 sudo cron \
  certbot python3-certbot-apache conntrack ssl-cert

systemd_ok && systemctl enable --now atd >/dev/null 2>&1 || true

# ------------------------------------------------------------------- files
log "Deploying files"

install -d -m 0755 "$DOCROOT" "$DOCROOT/assets" "$DOCROOT/assets/fonts" "$STATE_DIR"
install -m 0644 -o root -g root "$FILES/index.php" "$DOCROOT/index.php"
install -m 0644 -o root -g root "$FILES/mfa.php" "$DOCROOT/mfa.php"
install -m 0644 -o root -g root "$FILES/portal-lib.php" "$DOCROOT/portal-lib.php"
install -m 0644 -o root -g root "$FILES/assets/qrcode.js" "$DOCROOT/assets/qrcode.js"
install -m 0644 -o root -g root "$FILES/assets/bootstrap.min.css" "$DOCROOT/assets/bootstrap.min.css"
install -m 0644 -o root -g root "$FILES/assets/fonts.css" "$DOCROOT/assets/fonts.css"
install -m 0644 -o root -g root "$FILES/assets/fonts/"*.woff2 "$DOCROOT/assets/fonts/"
install -d -m 0755 /var/www/gate-api
install -m 0644 -o root -g root "$FILES/api/index.php" /var/www/gate-api/index.php
install -d -m 0755 /var/www/acme-challenge

# Shared state/stage dir — portal-lib.php, the /api endpoint, gate-admin.sh
# and update-cdn-whitelist.sh all read/write under here.
install -d -m 0755 /config /config/logs /config/logs/audit /config/state /config/jobs \
  /config/stage /config/vhosts /config/certs
# www-data writes portal/api logs and staged jobs through PHP.
chown www-data:www-data /config/logs /config/jobs /config/stage 2>/dev/null || true
# /config/auth holds the gate htpasswd + per-user portal attrs (TOTP seeds,
# must_reset flags) — on docker the entrypoint makes the same dir; the
# portal's self-service MFA/password flows write it as www-data.
install -d -m 0750 -o www-data -g www-data /config/auth
# Portal + admin sessions persist here so a restart doesn't log anyone out.
install -d -m 0700 -o www-data -g www-data /config/sessions

for s in ip-whitelist.sh setup-whitelist-firewall.sh \
         update-cdn-whitelist.sh whitelist-maint-mode.sh \
         tcp-forward-setup.sh tcp-forward-run.sh update-config.sh \
         ddns-update.sh cert-relink.sh security-update.sh \
         wl-expire.sh log-guard.sh gate-admin.sh; do
  install -m 0755 -o root -g root "$FILES/$s" "$SBIN/$s"
done
ln -sf update-cdn-whitelist.sh "$SBIN/update-cloudflare-whitelist.sh"  # legacy alias

cat > "$CONF" <<EOF
# Written by install.sh — see files/gated.conf.example for docs.
CONF_VERSION="1"
LAN_CIDR="$CFGA_LAN_CIDR"
GATE_HOSTNAME="$CFGA_HOSTNAME"
CDN_PROVIDER="cloudflare"
PORTAL_WAN="yes"
ALLOW_PERMANENT="$CFGA_ALLOW_PERMANENT"
FORWARD_MAP="${CFGA_FORWARDS:-}"
FORWARD_NAMES=""
IPV6_ENABLED="$CFGA_IPV6"
LAN6_CIDRS="fe80::/10"
CONFIG_DIR="/config"
EOF
chmod 0644 "$CONF"

# ------------------------------------------------------------------ sudoers
log "Configuring sudo (arg-pinned to the whitelist actions + gate-pass)"

PHP_USER="www-data"  # mod_php under Debian apache2
cat > "$SUDOERS" <<EOF
$PHP_USER ALL=(root) NOPASSWD: $SBIN/ip-whitelist.sh add *, \\
    $SBIN/ip-whitelist.sh remove *, \\
    $SBIN/ip-whitelist.sh permanent *, \\
    $SBIN/gate-admin.sh gate-pass *
EOF
chmod 0440 "$SUDOERS"
visudo -cf "$SUDOERS" >/dev/null || die "sudoers file failed visudo check"

for f in /etc/sudoers.d/*; do
  [[ "$f" == "$SUDOERS" ]] && continue
  if grep -q "whitelist" "$f" 2>/dev/null; then
    warn "Stray whitelist sudoers in $f — review or remove."
  fi
done

# ------------------------------------------------------- fallback cert
# The gate vhost references /config/certs/gate.{crt,key} — without a pair
# Apache will not even start. Seed a self-signed fallback; cert-relink.sh
# repoints the symlinks once an LE lineage covers GATE_HOSTNAME.
CERTD=/config/certs
if [[ ! -f "$CERTD/admin.crt" || ! -f "$CERTD/admin.key" ]]; then
  openssl req -x509 -newkey rsa:2048 -sha256 -days 3650 -nodes \
    -subj "/CN=gated-admin" \
    -keyout "$CERTD/admin.key" -out "$CERTD/admin.crt" >/dev/null 2>&1
  chmod 0600 "$CERTD/admin.key"
fi
ln -sfn "$CERTD/admin.crt" "$CERTD/gate.crt"
ln -sfn "$CERTD/admin.key" "$CERTD/gate.key"

# certbot state lives in the shared /config dir, same as the container.
install -d -m 0755 /config/letsencrypt/renewal-hooks/deploy
if [[ -L /etc/letsencrypt ]]; then
  ln -sfn /config/letsencrypt /etc/letsencrypt
elif [[ -d /etc/letsencrypt ]]; then
  mv /etc/letsencrypt /config/letsencrypt 2>/dev/null || true
  [[ -d /config/letsencrypt ]] && ln -sfn /config/letsencrypt /etc/letsencrypt
else
  ln -sfn /config/letsencrypt /etc/letsencrypt
fi

# certbot deploy hook — after issuing/renewing the GATE_HOSTNAME lineage,
# repoint the gate symlinks and reload. certbot exports RENEWED_LINEAGE.
cat > /config/letsencrypt/renewal-hooks/deploy/relink-gate-cert.sh <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
GH="$(grep -oP 'GATE_HOSTNAME="\K[^"]+' /etc/gated.conf 2>/dev/null || true)"
[[ -n "$GH" && -n "${RENEWED_LINEAGE:-}" ]] || exit 0
hit=''
while read -r n; do
  [[ -n "$n" ]] || continue
  if [[ "$n" == "$GH" ]]; then hit=1; break; fi
  if [[ "$n" == \*.* ]]; then
    suffix="${n#\*.}"
    case "$GH" in
      *."$suffix")
        pre="${GH%.$suffix}"
        [[ -n "$pre" && "$pre" != *.* ]] && hit=1
        ;;
    esac
  fi
  [[ -n "$hit" ]] && break
done < <(openssl x509 -in "$RENEWED_LINEAGE/cert.pem" -noout -ext subjectAltName 2>/dev/null \
         | grep -o 'DNS:[^, ]*' | cut -d: -f2 || true)
[[ -n "$hit" ]] || exit 0
ln -sfn "$RENEWED_LINEAGE/fullchain.pem" /config/certs/gate.crt
ln -sfn "$RENEWED_LINEAGE/privkey.pem"   /config/certs/gate.key
# graceful on a stopped server STARTS it — hook may run during container
# boot before the foreground exec; never daemonize httpd from here.
pidof apache2 >/dev/null 2>&1 && apachectl configtest >/dev/null 2>&1 \
  && apachectl graceful || true
EOF
chmod 0755 /config/letsencrypt/renewal-hooks/deploy/relink-gate-cert.sh

# ----------------------------------------------------- apache hardening fix
# Some distros ship apache2.service with InaccessiblePaths covering
# /etc/sudoers* — which silently breaks sudo from mod_php. Reset those two
# entries via a drop-in (survives package upgrades) when detected.
if systemd_ok && systemctl cat apache2 2>/dev/null | grep -q 'InaccessiblePaths=-/etc/sudoers'; then
  log "Apache unit blocks /etc/sudoers — installing drop-in override"
  install -d /etc/systemd/system/apache2.service.d
  cat > /etc/systemd/system/apache2.service.d/sudoers.conf <<'EOF'
[Service]
InaccessiblePaths=
InaccessiblePaths=/boot /root -/etc/ssh -/etc/apt -/etc/.git -/etc/.svn
EOF
  systemctl daemon-reload
fi

# ------------------------------------------------------------------- vhost
log "Setting up Apache vhost + basic auth"

htpasswd -cbB "$HTPASSWD" "$CFGA_USER" "$CFGA_PASS" >/dev/null
chmod 0640 "$HTPASSWD"; chown root:www-data "$HTPASSWD"

sed -e "s/@GATE_HOSTNAME@/$CFGA_HOSTNAME/g" \
    -e "s/@LISTEN_HTTP_PORT@/80/g" -e "s/@LISTEN_HTTPS_PORT@/443/g" \
  "$FILES/gate.vhost.conf" > /etc/apache2/sites-available/gated.conf

a2enmod ssl headers auth_basic authn_file remoteip >/dev/null 2>&1 || true
# Hardening parity with the docker image: hide version details, refuse
# TRACE echoes, keep PHP's version and session-ID handling tight.
sed -ri 's/^#?ServerTokens .*/ServerTokens Prod/; s/^#?ServerSignature .*/ServerSignature Off/' \
  /etc/apache2/conf-available/security.conf 2>/dev/null || true
grep -q '^TraceEnable Off' /etc/apache2/conf-available/security.conf 2>/dev/null \
  || printf 'TraceEnable Off\n' >> /etc/apache2/conf-available/security.conf
for ini in /etc/php/*/apache2/php.ini; do
  [ -f "$ini" ] && sed -ri 's/^expose_php = .*/expose_php = Off/; s/^;?session\.use_strict_mode = .*/session.use_strict_mode = 1/' "$ini"
done
# Edge-range remoteip include — update-cdn-whitelist.sh regenerates the
# target file; IncludeOptional tolerates it missing before the first run.
printf 'IncludeOptional /config/cdn-remoteip.conf\n' \
  > /etc/apache2/conf-enabled/00-cdn-remoteip.conf
# Whitelist API — bare-metal has no admin listener, so the gate's HTTPS
# vhost serves it via the IncludeOptional in gate.vhost.conf.
cat > /etc/apache2/conf-available/gate-api.conf <<'EOF'
Alias /api /var/www/gate-api
<Directory /var/www/gate-api>
    Options -Indexes
    Require all granted
    SetEnvIf Authorization "(.*)" HTTP_AUTHORIZATION=$1
</Directory>
EOF
a2ensite gated >/dev/null
# Stock sites serve real content over :80/:443 — the only cleartext this
# host may emit is the gate's HTTPS redirect and ACME challenges.
a2dissite 000-default default-ssl >/dev/null 2>&1 || true
systemd_ok && systemctl reload apache2 || true

# ----------------------------------------------------------------- certbot
if [[ "$CFGA_CERTBOT" == "yes" ]]; then
  log "Requesting Let's Encrypt certificate"
  EMAIL_ARGS=(--register-unsafely-without-email)
  [[ -n "${CFGA_EMAIL:-}" ]] && EMAIL_ARGS=(-m "$CFGA_EMAIL")
  if certbot --apache -d "$CFGA_HOSTNAME" -n --agree-tos "${EMAIL_ARGS[@]}" --redirect; then
    echo "Certificate issued; vhost now serves HTTPS."
  else
    warn "certbot failed. Is DNS for $CFGA_HOSTNAME pointing here and port 80 forwarded?"
    warn "You can re-run later: certbot --apache -d $CFGA_HOSTNAME"
  fi
fi

# ---------------------------------------------------------------- firewall
log "Applying firewall (INPUT DROP + whitelist gate)"
if "$SBIN/setup-whitelist-firewall.sh"; then
  echo "Firewall applied."
else
  warn "Firewall setup failed — check iptables availability/capabilities."
fi

# -------------------------------------------------------------------- cron
log "Installing maintenance cron entries (root crontab)"

{
  crontab -l 2>/dev/null \
    | grep -v 'gated:' \
    | grep -v 'setup-whitelist-firewall.sh\|whitelist-maint-mode.sh\|update-cdn-whitelist.sh' || true
  echo "# gated: firewall rebuild at boot"
  echo "@reboot /usr/local/sbin/setup-whitelist-firewall.sh"
  echo "# gated: renewal (maint-mode wraps certbot, then CF ranges refresh)"
  echo "0 5 * * 0 /usr/local/sbin/whitelist-maint-mode.sh start; certbot renew --quiet; /usr/local/sbin/whitelist-maint-mode.sh end; /usr/local/sbin/cert-relink.sh; /usr/local/sbin/update-cdn-whitelist.sh"
  echo "# gated: daily cert-link sweep (SAN-aware fallback coverage)"
  echo "35 5 * * * /usr/local/sbin/cert-relink.sh"
} | crontab -

# ----------------------------------------------------------- TCP forwarding
if [[ "$CFGA_DO_FORWARD" == "yes" ]]; then
  log "Setting up TCP passthrough: $CFGA_FORWARDS"
  if systemd_ok; then
    "$SBIN/tcp-forward-setup.sh" "$CFGA_FORWARDS"
  else
    warn "systemd absent — units written to /etc/systemd/system but not enabled."
    "$SBIN/tcp-forward-setup.sh" "$CFGA_FORWARDS" || true
  fi
fi

# ------------------------------------------------------ sample proxy vhost
if [[ "$CFGA_SAMPLE_VHOST" == "yes" ]]; then
  log "Creating reverse-proxy vhost: $CFGA_PROXY_HOST -> $CFGA_BACKEND"
  VNAME="$(echo "$CFGA_PROXY_HOST" | tr '. ' '-')"
  sed -e "s/@PROXY_HOSTNAME@/$CFGA_PROXY_HOST/g" \
      -e "s#@BACKEND_URL@#$CFGA_BACKEND#g" \
      -e "s/@VHOST_NAME@/$VNAME/g" \
      -e "s/@LISTEN_HTTP_PORT@/80/g" -e "s/@LISTEN_HTTPS_PORT@/443/g" \
      -e "s/@EXTRA_BLOCK@//g" \
    "$FILES/proxy.vhost.conf" > "/etc/apache2/sites-available/${VNAME}.conf"
  a2enmod proxy proxy_http >/dev/null 2>&1 || true
  a2ensite "$VNAME" >/dev/null
  systemd_ok && systemctl reload apache2 || true
  echo "Issue its cert with: certbot --apache -d $CFGA_PROXY_HOST"
fi

# ---------------------------------------------------------------- self-test
log "Self-test"

FAILURES=0
check() { # check <desc> <cmd...>
  local desc="$1"; shift
  if "$@" >/dev/null 2>&1; then echo "  PASS: $desc"; else echo "  FAIL: $desc"; FAILURES=$((FAILURES+1)); fi
}

check "ip-whitelist.sh syntax"        bash -n "$SBIN/ip-whitelist.sh"
check "setup-whitelist-firewall.sh"   bash -n "$SBIN/setup-whitelist-firewall.sh"
check "maint-mode syntax"             bash -n "$SBIN/whitelist-maint-mode.sh"
check "update-cdn syntax"             bash -n "$SBIN/update-cdn-whitelist.sh"
check "tcp-forward syntax"            bash -n "$SBIN/tcp-forward-setup.sh"
check "update-config syntax"          bash -n "$SBIN/update-config.sh"
check "gate-admin syntax"             bash -n "$SBIN/gate-admin.sh"
check "WHITELIST chain exists (v4)"   /usr/sbin/iptables -nL WHITELIST

if [[ "$CFGA_IPV6" == "yes" ]]; then
  check "WHITELIST chain exists (v6)" /usr/sbin/ip6tables -nL WHITELIST
fi

# Exercises the real PHP->sudo path without mutating state.
check "www-data sudo path" \
  sudo -u www-data sudo -n "$SBIN/ip-whitelist.sh" remove 203.0.113.254

if systemd_ok; then
  HTTP_CODE="$(curl -sk -o /dev/null -w '%{http_code}' http://127.0.0.1/ -H "Host: $CFGA_HOSTNAME" || true)"
  if [[ "$HTTP_CODE" == "301" ]]; then
    echo "  PASS: gate :80 vhost redirects to HTTPS (301)"
  else
    echo "  WARN: gate :80 vhost returned $HTTP_CODE (expected 301) — check apache config"
  fi
fi

# ----------------------------------------------------------------- summary
cat <<SUMMARY

========================================================================
INSTALL COMPLETE — $FAILURES self-test failure(s)

  Gate URL        https://$CFGA_HOSTNAME/
  Docroot         $DOCROOT
  Config          $CONF
  Whitelist chain WHITELIST (iptables$([ "$CFGA_IPV6" == "yes" ] && echo " + ip6tables"))
  Gate access     LAN $CFGA_LAN_CIDR always allowed
SUMMARY

cat <<SUMMARY

========================================================================
REMAINING MANUAL STEPS

Router/firewall (e.g. OPNsense at your WAN edge):
  1. Port forward  WAN:any TCP 443  -> $LAN_IP   (this host)
  2. Port forward  WAN:any TCP 80   -> $LAN_IP   (needed for Let's Encrypt)
SUMMARY

if [[ "$CFGA_DO_FORWARD" == "yes" ]]; then
  echo "  3. REPOINT NAT forwards for these ports to $LAN_IP (this host):"
  IFS=',' read -ra FPAIRS <<< "$CFGA_FORWARDS"
  for pair in "${FPAIRS[@]}"; do
    echo "       port ${pair##*:}  (currently targets ${pair%:*} — leaving that"
    echo "       backend directly reachable from WAN bypasses the gate)"
  done
  echo "  Manage later with: update-config.sh port add ip:port / remove port"
  echo "  HTTP services: prefer adding proxy vhosts (preserve client IPs via XFF)."
fi

cat <<SUMMARY
  4. Verify UPnP / NAT-PMP is DISABLED on WAN — otherwise LAN devices
     can punch their own holes past everything set up here.

Cloudflare (zone for $CFGA_HOSTNAME):
  1. DNS: A record  $CFGA_HOSTNAME  ->  <your public WAN IP>
     Proxy status: Proxied (orange cloud) — REQUIRED. The gate trusts
     CF-Connecting-IP; that header is only authoritative via the proxy.
  2. SSL/TLS mode: Full (strict) once the origin cert is issued.
  3. Optional hardening: WAF rule rate-limiting POSTs to $CFGA_HOSTNAME,
     or put Cloudflare Access in front for SSO instead of basic auth.
  4. Do NOT publish a second unproxied DNS record to $LAN_IP or the WAN
     IP — direct-IP access to 80/443 is already firewalled to CF ranges.

Backend host (if forwarding to a NAS):
  - Disable UPnP "Router Configuration" / port mapping requests.
  - Remove/disable its DDNS entry if not needed.

Verify end-to-end after DNS propagates:
  - Browse https://$CFGA_HOSTNAME/ (basic auth, then pick a duration)
  - sudo iptables -L WHITELIST -n   -> your whitelisted IP appears
========================================================================
SUMMARY

exit 0
