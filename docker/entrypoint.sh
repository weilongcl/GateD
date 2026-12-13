#!/usr/bin/env bash
# Container entrypoint — replaces install.sh + cron on bare metal.
# All persistent state lives under ONE mounted dir: /config.
#   /config/gated.conf   main config (optional; defaults apply)
#   /config/state/                 permanent.list, timed.list, markers
#   /config/auth/                  gate htpasswd + admin password hash
#   /config/certs/                 admin UI TLS cert (self-signed, auto-gen)
#   /config/letsencrypt/           certbot state (symlinked from /etc)
#   /config/vhosts/                admin-managed proxy vhosts (re-linked at boot)
#   /config/logs/                  per-vhost + per-port logs
#   /config/jobs/                  async job store (admin UI <-> gate-admin.sh)
#   /config/stage/                 write-staging for www-data (vhost/cron saves)
#   /config/sessions/              admin UI PHP sessions (must be www-data-writable)
set -euo pipefail

CONFIG_DIR="/config"
CONF_TARGET="$CONFIG_DIR/gated.conf"
CONF="/etc/gated.conf"
STATE_LINK="/var/lib/gated"
HTPASSWD="/etc/apache2/.htpasswd-gate"
MARKER="$CONFIG_DIR/state/.initialized"

# Generic system event log — shared format with gate-admin.sh's sysev.
sysev() {
  local d="${2//|/-}"; d="${d//$'\r'/ }"; d="${d//$'\n'/ }"
  printf '%s | %s | %s\n' "$(date -Is)" "$1" "$d" \
    >> "$CONFIG_DIR/logs/system.log" 2>/dev/null || true
}

# ---- 0) /config layout ------------------------------------------------------
mkdir -p "$CONFIG_DIR"/{state,auth,certs,letsencrypt,vhosts,logs/audit,jobs,stage,sessions}
# v1.0.1: audit history moved under logs/audit/ so the *.log rotation
# wildcard can't match it (a second stanza on the same file is a fatal
# duplicate). Migrate live + rotated copies from prior versions.
for f in "$CONFIG_DIR"/logs/whitelist-audit.log*; do
    [ -e "$f" ] || continue
    mv -n "$f" "$CONFIG_DIR/logs/audit/" 2>/dev/null || true
done
# www-data must be able to write where the admin app stages/submits work —
# sessions too, or PHP can't persist $_SESSION (CSRF fails on every POST).
chown -R www-data:www-data "$CONFIG_DIR/jobs" "$CONFIG_DIR/stage" "$CONFIG_DIR/auth" "$CONFIG_DIR/logs" "$CONFIG_DIR/sessions" 2>/dev/null || true
chmod 0750 "$CONFIG_DIR/auth" 2>/dev/null || true

# Canonical paths -> /config (scripts keep their usual locations).
# Skip when the conf is bind-mounted directly (old-style single-file mount —
# unlinking a mountpoint fails with EBUSY).
# Rebrand migration: installs that predate the GateD rename stored the conf
# as cloudflare-gate.conf — adopt it under the new name once.
if [[ -f "$CONFIG_DIR/cloudflare-gate.conf" && ! -f "$CONF_TARGET" ]]; then
  mv "$CONFIG_DIR/cloudflare-gate.conf" "$CONF_TARGET"
fi
if ! mountpoint -q "$CONF" 2>/dev/null; then
  # Adopt a pre-existing real-file conf into /config before linking over it.
  # No ! -f $CONF_TARGET guard: a regular-file $CONF is also what a sed -i
  # symlink break leaves behind, and it holds the live edits either way.
  if [[ -f "$CONF" && ! -L "$CONF" ]]; then
    cp "$CONF" "$CONF_TARGET"
  fi
  ln -sfn "$CONF_TARGET" "$CONF"
fi
if [[ ! -L "$STATE_LINK" ]]; then rm -rf "$STATE_LINK"; ln -sfn "$CONFIG_DIR/state" "$STATE_LINK"; fi
if [[ ! -L /etc/letsencrypt ]]; then rm -rf /etc/letsencrypt; ln -sfn "$CONFIG_DIR/letsencrypt" /etc/letsencrypt; fi
# certbot creates live/archive root:0700 — the admin UI reads them as
# www-data for the TLS table. Dirs only; privkey files stay 600.
chmod 0755 "$CONFIG_DIR/letsencrypt/live" "$CONFIG_DIR/letsencrypt/archive" 2>/dev/null || true
ln -sfn "$CONFIG_DIR/auth/.htpasswd-gate" "$HTPASSWD" 2>/dev/null || true
mkdir -p "$CONFIG_DIR/auth"

LAN_IP="$(ip -4 -o addr show dev eth0 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | head -1 || true)"

# ---- 1) Render gate vhost ServerName + listener ports (idempotent) ----------
# Container-internal listeners default to 580/5443 (5-prefix convention);
# the HOST-side publish ports (GATE_HTTP_PORT/GATE_HTTPS_PORT in conf) only
# drive docker compose + router NAT output on the Firewall & Docker tab.
LHTTP="$(grep -oP 'GATE_HTTP_LISTEN="\K[0-9]+' "$CONF" 2>/dev/null || true)";  LHTTP="${LHTTP:-580}"
LHTTPS="$(grep -oP 'GATE_HTTPS_LISTEN="\K[0-9]+' "$CONF" 2>/dev/null || true)"; LHTTPS="${LHTTPS:-5443}"
printf 'Listen %s\nListen %s\n' "$LHTTP" "$LHTTPS" > /etc/apache2/ports.conf
HOSTNAME_CFG="$(grep -oP 'GATE_HOSTNAME="\K[^"]+' "$CONF" 2>/dev/null || true)"
if [[ -n "$HOSTNAME_CFG" ]]; then
  sed -e "s/@GATE_HOSTNAME@/$HOSTNAME_CFG/g" \
      -e "s/@LISTEN_HTTP_PORT@/$LHTTP/g" -e "s/@LISTEN_HTTPS_PORT@/$LHTTPS/g" \
    /usr/share/gated/gate.vhost.conf \
    > /etc/apache2/sites-available/gated.conf
else
  sed -e "s/@GATE_HOSTNAME@/localhost/g" \
      -e "s/@LISTEN_HTTP_PORT@/$LHTTP/g" -e "s/@LISTEN_HTTPS_PORT@/$LHTTPS/g" \
    /usr/share/gated/gate.vhost.conf \
    > /etc/apache2/sites-available/gated.conf
  echo "NOTE: $CONF_TARGET not found — running with built-in defaults" >&2
  echo "      (LAN 192.168.0.0/16, IPv6 off, no forwards, permanent off)" >&2
fi

# ---- 2) Admin UI TLS cert: self-signed, generated once into /config ---------
CERT="$CONFIG_DIR/certs/admin.crt"; KEY="$CONFIG_DIR/certs/admin.key"
# Rebrand cleanup: certs minted before the rename carry the old CN — they
# still work, but regenerate so the presented identity matches the brand.
if [[ ! -f "$CERT" || ! -f "$KEY" ]] \
   || openssl x509 -in "$CERT" -noout -subject 2>/dev/null | grep -q 'cloudflare-gate-admin'; then
  SAN="DNS:$(hostname),DNS:gate-admin.local"
  [[ -n "$LAN_IP" ]] && SAN="$SAN,IP:$LAN_IP"
  openssl req -x509 -newkey rsa:2048 -sha256 -days 3650 -nodes \
    -subj "/CN=gated-admin" -addext "subjectAltName=$SAN" \
    -keyout "$KEY" -out "$CERT" >/dev/null 2>&1
  chmod 0600 "$KEY"
  echo "Generated self-signed admin cert -> $CERT" >&2
fi
sed "s/@ADMIN_NAME@/$(hostname)/g" \
  /usr/share/gated/admin.vhost.conf \
  > /etc/apache2/sites-available/gate-admin.conf
a2ensite gate-admin >/dev/null 2>&1 || true

# Gate :5443 cert — /config/certs/gate.{crt,key} point at whichever LE
# lineage covers GATE_HOSTNAME (SAN-aware), else the self-signed admin
# pair. The relink itself runs below via cert-relink.sh once the deploy
# hooks it calls exist — an exact-name check here clobbered a correct
# link on every recreate when the FQDN sat inside another lineage.

# CDN remoteip plumbing — the IncludeOptional conf-enabled stub needs both
# files present at first boot; the range updater regenerates them each run.
# NOTE: mod_remoteip honors RemoteIPHeader from ANY client while the
# trusted-proxy list is empty, which would let visitors spoof REMOTE_ADDR
# (defeats the auth rate limiter and IP-based checks). Force the include to
# a no-header form whenever no edge ranges are present — covers both fresh
# boots and upgrades that persisted the old always-on header.
[[ -f "$CONFIG_DIR/cdn-ranges.txt" ]] || : > "$CONFIG_DIR/cdn-ranges.txt"
if [[ ! -s "$CONFIG_DIR/cdn-ranges.txt" ]]; then
    cat > "$CONFIG_DIR/cdn-remoteip.conf" <<'EOF'
# Intentionally empty — update-cdn-whitelist.sh writes RemoteIPHeader +
# RemoteIPTrustedProxyList here when CDN edge ranges are applied.
EOF
else
    [[ -f "$CONFIG_DIR/cdn-remoteip.conf" ]] || cat > "$CONFIG_DIR/cdn-remoteip.conf" <<'EOF'
<IfModule mod_remoteip.c>
    RemoteIPHeader CF-Connecting-IP
    RemoteIPTrustedProxyList /config/cdn-ranges.txt
</IfModule>
EOF
fi

# certbot deploy hook — after issuing/renewing the GATE_HOSTNAME lineage,
# repoint the gate symlinks and reload. certbot exports RENEWED_LINEAGE.
mkdir -p "$CONFIG_DIR/letsencrypt/renewal-hooks/deploy"
cat > "$CONFIG_DIR/letsencrypt/renewal-hooks/deploy/relink-gate-cert.sh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
GH="$(grep -oP 'GATE_HOSTNAME="\K[^"]+' /etc/gated.conf 2>/dev/null || true)"
[[ -n "$GH" && -n "${RENEWED_LINEAGE:-}" ]] || exit 0
# Coverage check, not a name check — the gate FQDN bundled as a SAN under
# a differently-named lineage still applies to the gate portal.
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
# graceful on a stopped server STARTS it — a boot-time call must not
# daemonize httpd ahead of the entrypoint's own foreground exec.
pidof apache2 >/dev/null 2>&1 && apachectl configtest >/dev/null 2>&1 \
  && apachectl graceful || true
EOF
chmod +x "$CONFIG_DIR/letsencrypt/renewal-hooks/deploy/relink-gate-cert.sh"

# Second deploy hook — repoint every vhost whose ServerName is covered by
# an installed lineage (exact or single-label wildcard SAN) whenever its
# SSLCertificateFile doesn't already point there: fallback certs, stale
# lineage links, and hand-edited paths all converge. Uncovered vhosts are
# left untouched. certbot runs deploy hooks on renew/run.
cat > "$CONFIG_DIR/letsencrypt/renewal-hooks/deploy/relink-vhost-certs.sh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
changed=0
for conf in /config/vhosts/*.conf; do
  [[ -f "$conf" ]] || continue
  # tr -d '\r': a conf uploaded with CRLF endings reads ServerName as
  # "host\r" and silently misses every coverage match.
  host="$(awk '$1=="ServerName"{print $2; exit}' "$conf" | tr -d '\r')"
  [[ -n "$host" ]] || continue
  lin=''
  for d in /config/letsencrypt/live/*/; do
    [[ -f "${d}cert.pem" ]] || continue
    while read -r n; do
      [[ -n "$n" ]] || continue
      if [[ "$n" == "$host" ]]; then lin="${d%/}"; break; fi
      if [[ "$n" == \*.* ]]; then
        suffix="${n#\*.}"
        case "$host" in
          *."$suffix")
            pre="${host%.$suffix}"
            [[ -n "$pre" && "$pre" != *.* ]] && lin="${d%/}"
            ;;
        esac
      fi
      [[ -n "$lin" ]] && break
    done < <(openssl x509 -in "${d}cert.pem" -noout -ext subjectAltName 2>/dev/null \
             | grep -o 'DNS:[^, ]*' | cut -d: -f2 || true)
    [[ -n "$lin" ]] && break
  done
  [[ -n "$lin" ]] || continue
  # Rewrite whenever the current cert isn't the covering lineage — stale
  # links to renamed/deleted lineages and hand-edited cert paths both get
  # corrected. Vhosts no lineage covers are left completely alone.
  cur="$(awk '$1=="SSLCertificateFile"{print $2; exit}' "$conf" | tr -d '\r')"
  [[ "$cur" == "$lin/fullchain.pem" ]] && continue
  sed -i "s|SSLCertificateFile .*|SSLCertificateFile $lin/fullchain.pem|;
          s|SSLCertificateKeyFile .*|SSLCertificateKeyFile $lin/privkey.pem|" "$conf"
  echo "relink-vhost-certs: $(basename "$conf") -> $lin"
  changed=1
done
if [[ "$changed" == 1 ]] && pidof apache2 >/dev/null 2>&1 \
   && apachectl configtest >/dev/null 2>&1; then
  apachectl graceful || true
fi
EOF
chmod +x "$CONFIG_DIR/letsencrypt/renewal-hooks/deploy/relink-vhost-certs.sh"

# Boot cert sweep — SAN-aware: repoints gate.crt/key onto the lineage
# covering GATE_HOSTNAME, or back onto the self-signed pair when dangling.
/usr/local/sbin/cert-relink.sh || true

# ---- 3) Re-link admin-managed vhosts persisted in /config/vhosts ------------
# Migration: vhosts saved before the 5-prefix listener change still bind
# *:80/*:443 — rewrite them onto the configured listeners (idempotent).
for v in "$CONFIG_DIR"/vhosts/*.conf; do
  [[ -f "$v" ]] || continue
  sed -i -e "s|<VirtualHost \*:80>|<VirtualHost *:$LHTTP>|g" \
         -e "s|<VirtualHost \*:443>|<VirtualHost *:$LHTTPS>|g" "$v"
  # Heal confs written while the template referenced Debian snakeoil — that
  # package isn't installed, so the last (effective) cert directive pointed
  # at a missing file and broke configtest for every vhost-save.
  sed -i -e "s|/etc/ssl/certs/ssl-cert-snakeoil.pem|$CONFIG_DIR/certs/admin.crt|g" \
         -e "s|/etc/ssl/private/ssl-cert-snakeoil.key|$CONFIG_DIR/certs/admin.key|g" "$v"
  # Drop redirect-only blocks on the HTTPS listener that self-target their
  # own ServerName — a generation bug emitted them ahead of the real proxy
  # block, where they shadowed it with an https->same-host loop.
  awk -v port="$LHTTPS" '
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
    }' "$v" > "$v.tmp" && mv "$v.tmp" "$v"
  ln -sfn "$v" "/etc/apache2/sites-enabled/$(basename "$v")"
done
if ! apachectl configtest >/dev/null 2>&1; then
  # One broken persisted conf must not take down the rest: unlink all, then
  # re-enable one at a time and keep only those that survive configtest.
  # Without this, every FQDN falls through to the default vhost — the
  # Access Portal — which looks like "all vhosts point at the gate".
  echo "WARNING: a persisted vhost breaks configtest — isolating it" >&2
  for v in "$CONFIG_DIR"/vhosts/*.conf; do
    [[ -f "$v" ]] || continue
    rm -f "/etc/apache2/sites-enabled/$(basename "$v")"
  done
  for v in "$CONFIG_DIR"/vhosts/*.conf; do
    [[ -f "$v" ]] || continue
    ln -sfn "$v" "/etc/apache2/sites-enabled/$(basename "$v")"
    if ! apachectl configtest >/dev/null 2>&1; then
      echo "WARNING: disabling broken vhost $(basename "$v")" >&2
      rm -f "/etc/apache2/sites-enabled/$(basename "$v")"
    fi
  done
fi

# ---- 4) Gate basic-auth creds (persist under /config/auth) -------------------
if [[ ! -f "$CONFIG_DIR/auth/.htpasswd-gate" ]]; then
  GU="${GATE_USER:-admin}"; GU="${GU,,}"   # usernames are canonical lowercase
  if [[ -z "${GATE_PASS:-}" ]]; then
    GATE_PASS="$(head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \n')"
    echo "================================================" >&2
    echo "No GATE_PASS set — generated gate credentials:" >&2
    echo "    user: $GU" >&2
    echo "    pass: $GATE_PASS" >&2
    echo "Set GATE_USER/GATE_PASS env, or change in admin UI." >&2
    echo "================================================" >&2
  fi
  htpasswd -cbB "$CONFIG_DIR/auth/.htpasswd-gate" "$GU" "$GATE_PASS" >/dev/null
  chmod 0640 "$CONFIG_DIR/auth/.htpasswd-gate"
fi

# ---- 5) Firewall -------------------------------------------------------------
if iptables -nL INPUT >/dev/null 2>&1; then
  /usr/local/sbin/setup-whitelist-firewall.sh \
    || echo "WARNING: firewall setup failed" >&2
  # The docker bridge gateway is how host-originated connections (and all
  # traffic on userland-proxy platforms) appear — without this the published
  # UI ports are unreachable from the docker host itself. Scoped to the UI
  # ports so forwarded TCP keeps its whitelist semantics.
  DOCKER_GW="$(ip -4 route 2>/dev/null | awk '/^default/ {print $3; exit}')"
  if [[ -n "$DOCKER_GW" ]]; then
    iptables -C WHITELIST -s "$DOCKER_GW/32" -p tcp -m multiport --dports ${LHTTP},${LHTTPS},54321 \
      -j ACCEPT -m comment --comment "docker-host" 2>/dev/null \
      || iptables -A WHITELIST -s "$DOCKER_GW/32" -p tcp -m multiport --dports ${LHTTP},${LHTTPS},54321 \
        -j ACCEPT -m comment --comment "docker-host"
  fi
else
  echo "WARNING: iptables unavailable — run with --cap-add NET_ADMIN" >&2
fi

# ---- 6) Job daemons + maintenance crontab ------------------------------------
# Logrotate for everything under /config/logs (apache, socat, audit, auth).
# copytruncate because apache/socat/PHP hold open file handles — rotate
# copies then truncates the live file, no reloads needed. The bound on
# disk use is maxsize x rotate per family plus log-guard's hard total
# quota — day-count retention is deliberately not promised.
cat > /etc/logrotate.d/gated <<'EOF'
# The audit trail gets deeper archive capacity than the rest: whitelist
# add/remove/expire history is the record of who was let in and why.
# It lives under logs/audit/ so the *.log wildcard below can never match
# it (duplicate stanzas are fatal).
/config/logs/audit/whitelist-audit.log {
    weekly
    rotate 104
    maxsize 50M
    compress
    delaycompress
    missingok
    notifempty
    copytruncate
    su root root
    postrotate
        # copytruncate empties the live file — seed it back with the tail
        # of the rotated copy so the UI's live views keep recent history.
        # (.1 is still uncompressed thanks to delaycompress.)
        tail -n 500 "$1.1" > "$1" 2>/dev/null || true
    endscript
}
/config/logs/*.log {
    weekly
    rotate 52
    maxsize 50M
    compress
    delaycompress
    missingok
    notifempty
    copytruncate
    su root root
    postrotate
        tail -n 500 "$1.1" > "$1" 2>/dev/null || true
    endscript
}
EOF
atd 2>/dev/null || true
cron 2>/dev/null || true
{
  # The @reboot firewall rebuild always stays (parity with bare metal; the
  # entrypoint also rebuilds directly, but this covers a cron-only restart).
  echo "@reboot /usr/local/sbin/setup-whitelist-firewall.sh"
  # The cron spool isn't under /config, so a recreate wipes it — restore the
  # UI-saved crontab if one exists. Each managed job keeps its saved line
  # when present, else its default schedule.
  saved=""
  [[ -f "$CONFIG_DIR/state/crontab.saved" ]] \
    && saved="$(grep -vF 'setup-whitelist-firewall.sh' "$CONFIG_DIR/state/crontab.saved" || true)"
  emit_job() { # $1 = match substring, $2 = default line, $3 = optional substring to strip
    local line
    line="$(printf '%s\n' "$saved" | grep -F "$1" | head -1 || true)"
    if [[ -n "$line" ]]; then
      saved="$(printf '%s\n' "$saved" | grep -vF "$1" || true)"
    else
      line="$2"
    fi
    [[ -n "${3:-}" ]] && line="${line/$3/}"
    echo "$line"
  }
  emit_job 'logrotate' '27 3 * * 0 /usr/sbin/logrotate /etc/logrotate.d/gated'
  # The quota guard runs hourly, timed just after the weekly rotation
  # slot — on rotation day it vacuums the freshly-created archives, and
  # the rest of the week it force-rotates oversized live files and keeps
  # the total under /config/logs at or under 500MB.
  emit_job 'log-guard' '32 * * * * /usr/local/sbin/log-guard.sh'
  # Like the CDN refresh below: the scheduled DDNS check stays commented
  # out while DDNS_ENABLED is off — no hourly no-op process. The Dynamic
  # DNS page toggle (un)comments it via ddns_cron_sync.
  ddns_default='7 * * * * /usr/local/sbin/ddns-update.sh'
  [[ "$(grep -oP 'DDNS_ENABLED="\K[^"]*' /etc/gated.conf 2>/dev/null)" == "yes" ]] \
    || ddns_default="# [ddns:off — DDNS not enabled] $ddns_default"
  emit_job 'ddns-update.sh' "$ddns_default"
  # Certbot renewal and the CDN edge refresh are separate jobs with their own
  # schedules. An older saved crontab may still carry the CDN refresh as a tail
  # on the renewal line — strip it so the two stay independent.
  emit_job 'certbot renew' '5 5 * * 0 /usr/local/sbin/whitelist-maint-mode.sh start; certbot renew --quiet; /usr/local/sbin/whitelist-maint-mode.sh end' '; /usr/local/sbin/update-cdn-whitelist.sh'
  # The CDN refresh default is commented out while the Access Portal is not
  # exposed to the internet (PORTAL_WAN); the Settings toggle (un)comments it.
  cdn_default='15 5 * * 0 /usr/local/sbin/update-cdn-whitelist.sh'
  [[ "$(grep -oP 'PORTAL_WAN="\K[^"]*' /etc/gated.conf 2>/dev/null)" == "yes" ]] \
    || cdn_default="# [portal-wan:off — Access Portal not exposed to the internet] $cdn_default"
  emit_job 'update-cdn-whitelist.sh' "$cdn_default"
  emit_job 'security-update.sh' '40 4 * * 3 /usr/local/sbin/security-update.sh'
  emit_job 'cert-relink.sh' '35 5 * * * /usr/local/sbin/cert-relink.sh'
  printf '%s\n' "$saved" | grep -v '^[[:space:]]*$' || true
} | crontab - 2>/dev/null || true
touch "$MARKER"

# ---- 7) Port forwards (socat tcp/udp listeners w/ pidfiles + per-port logs) -
/usr/local/sbin/gate-admin.sh respawn-forwards || true

echo "GateD container ready (LAN IP: ${LAN_IP:-unknown})"
echo "  admin UI: https://<host>:54321/ (self-signed cert — LAN only)"
# Anything that ran apachectl graceful during boot (deploy hooks, relink
# sweeps) daemonizes httpd — a second instance makes the foreground exec
# fail and the container exits 0. Stop any strays first; bounded wait.
apachectl stop >/dev/null 2>&1 || true
for _ in $(seq 1 50); do pidof apache2 >/dev/null 2>&1 || break; sleep 0.1; done
# Exec apache2 directly, not via the apachectl wrapper: apachectl is a
# shell script and stays PID1 running apache2 as a CHILD — and a PID1
# without a signal handler can't be TERMed, which silently broke the
# admin UI's `kill -TERM 1` restart (and made docker stop fall back to
# SIGKILL after timeout). With apache2 as PID1, TERM behaves correctly.
if [[ -f "$CONFIG_DIR/state/.restart-requested" ]]; then
  sysev boot "ready (after UI-requested restart @ $(cat "$CONFIG_DIR/state/.restart-requested" 2>/dev/null))"
else
  sysev boot "ready (lan ${LAN_IP:-unknown})"
fi
# shellcheck source=/dev/null
APACHE_CONFDIR="${APACHE_CONFDIR:-/etc/apache2}"   # envvars derives paths from this
set +u; . /etc/apache2/envvars; set -u             # envvars uses unguarded expansions
mkdir -p "${APACHE_RUN_DIR:-/var/run/apache2}" "${APACHE_LOCK_DIR:-/var/lock/apache2}"
exec apache2 -DFOREGROUND
