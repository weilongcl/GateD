#!/usr/bin/env bash
# gate-admin.sh — privileged operations for the admin web UI. www-data gets
# NOPASSWD on THIS SCRIPT ONLY; every subcommand is whitelisted and validates
# its own arguments before touching anything. Never passes input through a
# shell — all external commands are exec'd as argv arrays.
#
# Subcommands:
#   apply-firewall                    rebuild WHITELIST chain from conf
#   respawn-forwards                  restart socat listeners from FORWARD_MAP
#   conf-set KEY=VALUE [...]          update allowlisted conf keys (validated)
#   conf-init                         write a default conf if none exists
#   vhost-save NAME                   install staged vhost (configtest-gated)
#   vhost-del NAME                    remove vhost + disable site
#   apache-reload                     graceful reload after configtest
#   job-run JOBID                     execute a queued job (certbot) async
#   cron-get                          dump root crontab
#   cron-set STAGEFILE                install staged crontab
#   ddns-run [--entry N] [--force]    run a DDNS update pass (all entries or just N)
#   ddns-add P H Z U PW T URL         append a DDNS entry (tab-separated store)
#   ddns-del N                        remove entry N (1-based, non-blank lines)
#   ddns-list                         print entries with secrets masked
#   gate-pass USER                    set gate basic-auth password (from stdin hash? no: arg)
#   wl-list                           dump WHITELIST chain rules (v4 + v6)
#   wl-add IP DURATION                timed whitelist entry (expires via at)
#   wl-perm IP                        permanent whitelist entry (persisted)
#   wl-del IP                         remove whitelist entry
#   api-key-gen                       create the single portal API key (prints it once)
#   api-key-del                       delete the API key
#   api-key-status                    "exists" or "none"
#   backup-make NAME                  tar.gz /config into $STAGE_DIR (no logs, no admin passwd)
#   backup-restore NAME               sanity-check a staged tar.gz and restore it
#   restart                           preflight checks, then kill PID1
#   status                            emit key=value status lines
set -euo pipefail

CONF="/etc/gated.conf"
SBIN="/usr/local/sbin"
CONFIG_DIR="${CONFIG_DIR:-/config}"
DDNS_ENTRIES="$CONFIG_DIR/ddns-entries.tsv"
JOBS_DIR="$CONFIG_DIR/jobs"
STAGE_DIR="$CONFIG_DIR/stage"
VHOSTS_DIR="$CONFIG_DIR/vhosts"
LOGS_DIR="$CONFIG_DIR/logs"
FORWARD_PIDS="/run/gate-forwards"
RESTART_FLAG="$CONFIG_DIR/state/.restart-requested"
HTPASSWD="/etc/apache2/.htpasswd-gate"
RESERVED_PORTS="54321"   # admin UI — never a forward destination

die() { echo "ERROR: $*" >&2; exit 1; }

# Generic system event log — /config/logs/system.log, one line per event:
# ts | event | detail. Sanitized so a detail can't forge extra lines.
sysev() {
  local d="${2//|/-}"; d="${d//$'\r'/ }"; d="${d//$'\n'/ }"
  mkdir -p "$LOGS_DIR" 2>/dev/null || true
  printf '%s | %s | %s\n' "$(date -Is)" "$1" "$d" >> "$LOGS_DIR/system.log" 2>/dev/null || true
}

# ------------------------------------------------------------------ helpers
# Parse one FORWARD_MAP entry -> prints "LISTEN TARGET_IP TARGET_PORT PROTO".
# Accepts "ip:port" (listen == port) or "listen:ip:port" triples, each with
# an optional "/tcp|udp|both" suffix (default tcp). Bracketed v6 targets
# ([fd00::1]:6690) parse as pairs.
map_entry() {
  local e="$1" proto="tcp"
  if [[ "$e" == */* ]]; then
    proto="${e##*/}"; e="${e%/*}"
    [[ "$proto" == tcp || "$proto" == udp || "$proto" == both ]] || return 1
  fi
  if [[ "$e" =~ ^([0-9]+):(.+):([0-9]+)$ ]]; then
    echo "${BASH_REMATCH[1]} ${BASH_REMATCH[2]} ${BASH_REMATCH[3]} $proto"
  elif [[ "$e" =~ ^(.+):([0-9]+)$ ]]; then
    echo "${BASH_REMATCH[2]} ${BASH_REMATCH[1]} ${BASH_REMATCH[2]} $proto"
  else
    return 1
  fi
}

valid_port() {
  [[ "$1" =~ ^[0-9]+$ && "$1" -ge 1 && "$1" -le 65535 ]]
}

check_listen_port() {
  local lp="$1" proto="${2:-tcp}"
  valid_port "$lp" || die "invalid port: $lp"
  lp=$((10#$lp))   # canonicalize: '054321' is the same socket as '54321'
  for r in $RESERVED_PORTS; do
    [[ "$lp" == "$r" ]] && die "port $lp is reserved for the admin UI"
  done
  # UDP shares no socket space with the gate's TCP binds — no collision.
  [[ "$proto" == "udp" ]] && return 0
  for il in "${GATE_HTTP_LISTEN:-80}" "${GATE_HTTPS_LISTEN:-443}"; do
    [[ "$lp" == "$il" ]] \
      && echo "WARNING: $lp is the gate's internal listener — the forward will collide with Apache" >&2
  done
  # The gate's configured publish ports — a forward on either collides
  # with the docker port binding for the gate itself.
  for g in $(grep -oP 'GATE_(HTTP|HTTPS)_PORT="\K[0-9]+' "$CONF" 2>/dev/null); do
    [[ "$lp" == "$g" ]] \
      && echo "WARNING: $lp is the configured gate publish port — the docker bind will collide" >&2
  done
  return 0 # keep set -e callers alive — the last [[ ]] would otherwise return 1
}

valid_cidr() {
  python3 - "$1" <<'PY' 2>/dev/null
import ipaddress, sys
try:
    ipaddress.ip_network(sys.argv[1], strict=False)
except ValueError:
    sys.exit(1)
PY
}

valid_host_or_ip() {
  # hostname (RFC-952-ish), IPv4, or [bracketed]/bare IPv6
  [[ "$1" =~ ^[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?$ ]] && return 0
  [[ "$1" =~ ^\[[0-9A-Fa-f:]+\]$ ]] && return 0
  python3 - "$1" <<'PY' 2>/dev/null
import ipaddress, sys
try:
    ipaddress.ip_address(sys.argv[1])
except ValueError:
    sys.exit(1)
PY
}

set_conf_var() {
  local key="$1" val="$2"
  # Escape sed replacement specials (& | \) or values containing them
  # (e.g. a DDNS URL query string) corrupt the conf on rewrite.
  local esc_val
  esc_val="$(printf '%s' "$val" | sed 's/[&|\\]/\\&/g')"
  if grep -q "^${key}=" "$CONF" 2>/dev/null; then
    # --follow-symlinks is load-bearing: plain sed -i replaces the
    # /etc -> /config symlink with a regular file, silently orphaning
    # all conf writes in the container's writable layer (lost on recreate).
    sed -i --follow-symlinks "s|^${key}=.*|${key}=\"${esc_val}\"|" "$CONF"
  else
    echo "${key}=\"${val}\"" >> "$CONF"
  fi
}

conf_preflight() {
  # Refuse to restart onto a conf that would break the next boot.
  [[ -f "$CONF" ]] || return 0   # no conf = defaults, always bootable
  bash -n "$CONF" 2>/dev/null || die "conf has syntax errors — refusing"
  local map
  map="$(grep -oP '^FORWARD_MAP="\K[^"]+' "$CONF" 2>/dev/null || true)"
  local e
  IFS=',' read -ra _e <<< "${map:-}"
  for e in "${_e[@]}"; do
    [[ -z "$e" ]] && continue
    map_entry "$e" >/dev/null || die "FORWARD_MAP entry unparsable: $e"
  done
}

spawn_forwards() {
  mkdir -p "$FORWARD_PIDS" "$LOGS_DIR"
  local map e lp tgt tp proto pp protos
  map="$(grep -oP '^FORWARD_MAP="\K[^"]+' "$CONF" 2>/dev/null || true)"
  IFS=',' read -ra _e <<< "${map:-}"
  for e in "${_e[@]}"; do
    [[ -z "$e" ]] && continue
    read -r lp tgt tp proto <<< "$(map_entry "$e")" || continue
    protos="$proto"; [[ "$proto" == "both" ]] && protos="tcp udp"
    for pp in $protos; do
      setsid "$SBIN/tcp-forward-run.sh" "$lp" 4 "$pp" >>"$LOGS_DIR/${pp}-${lp}.log" 2>&1 &
      echo $! > "$FORWARD_PIDS/${lp}-${pp}.pid"
      echo "forward ${pp}/${lp} -> ${tgt}:${tp} (pid $!)"
    done
  done
}

# -------------------------------------------------------------- subcommands
cmd="${1:-}"; [[ $# -gt 0 ]] && shift
case "$cmd" in

apply-firewall)
  sysev firewall "ruleset applied"
  exec "$SBIN/setup-whitelist-firewall.sh"
  ;;

respawn-forwards)
  mkdir -p "$FORWARD_PIDS"
  for f in "$FORWARD_PIDS"/*.pid; do
    [[ -f "$f" ]] || continue
    kill "$(cat "$f")" 2>/dev/null || true
    rm -f "$f"
  done
  spawn_forwards
  ;;

conf-init)
  [[ -f "$CONF" ]] && { echo "conf exists"; exit 0; }
  cat > "$CONF" <<'EOF'
# /etc/gated.conf — generated by gate-admin conf-init
CONF_VERSION="1"
GATE_HOSTNAME=""
CDN_PROVIDER="cloudflare"
PORTAL_WAN="no"
LAN_CIDR="192.168.0.0/16"
EXTRA_CIDRS=""
IPV6_ENABLED="no"
LAN6_CIDRS="fe80::/10"
EXTRA6_CIDRS=""
ALLOW_PERMANENT="no"
GATE_HTTP_PORT="580"
GATE_HTTPS_PORT="5443"
# Container-internal Apache listeners — 5-prefixed like everything else.
# Publish ports above are the HOST side; these are the container side and
# only matter inside the container (bare metal uses 80/443).
GATE_HTTP_LISTEN="580"
GATE_HTTPS_LISTEN="5443"
FORWARD_MAP=""
FORWARD_NAMES=""
DDNS_ENABLED="no"
DDNS_PROVIDER="dyndns"
DDNS_HOSTNAME=""
DDNS_ZONE=""
DDNS_USER=""
DDNS_PASS=""
DDNS_TOKEN=""
DDNS_URL=""
EOF
  echo "wrote default $CONF"
  ;;

conf-set)
  [[ $# -ge 1 ]] || die "conf-set needs KEY=VALUE pairs"
  if [[ ! -f "$CONF" ]]; then
    "$0" conf-init >/dev/null
  fi
  # Snapshot the map so a FORWARD_MAP change — from any caller — respawns
  # the socat listeners at the end. Unrelated writes leave them alone.
  map_before="$(grep -oP '^FORWARD_MAP="\K[^"]+' "$CONF" 2>/dev/null || true)"
  setkeys=''
  for kv in "$@"; do
    key="${kv%%=*}"; val="${kv#*=}"
    [[ "$kv" == *=* ]] || die "not KEY=VALUE: $kv"
    # /etc/gated.conf is sourced by root scripts — a value that survives
    # storage inside "..." may still expand ($(), ``, ${}) or break quoting
    # (") into full root code execution. Refuse every such character.
    case "$val" in
      *'"'*|*'`'*|*'$'*|*"'"*|*'\'*|*$'\n'*|*$'\r'*|*$'\t'*)
        die "$key: value may not contain quotes, dollar, backtick, backslash, or control chars" ;;
    esac
    case "$key" in
      GATE_HOSTNAME)
        [[ "$val" =~ ^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$ || -z "$val" ]] \
          || die "bad hostname: $val"
        if [[ -n "$val" ]] && grep -rhoiP '^\s*ServerName\s+\K\S+' "$VHOSTS_DIR" 2>/dev/null \
             | tr 'A-Z' 'a-z' | grep -Fxq "${val,,}"; then
          die "GATE_HOSTNAME collides with an existing vhost ServerName: $val"
        fi ;;
      CDN_PROVIDER)
        [[ "$val" =~ ^(cloudflare|cloudfront|gcore)$ ]] \
          || die "CDN_PROVIDER must be cloudflare|cloudfront|gcore" ;;
      DDNS_ENABLED)
        [[ "$val" == "yes" || "$val" == "no" ]] || die "DDNS_ENABLED must be yes|no" ;;
      DDNS_PROVIDER)
        [[ "$val" =~ ^(cloudflare|dyndns|duckdns|desec|custom)$ ]] \
          || die "DDNS_PROVIDER must be cloudflare|dyndns|duckdns|desec|custom" ;;
      DDNS_HOSTNAME|DDNS_ZONE)
        [[ "$val" =~ ^[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?(,[A-Za-z0-9._-]+)*$ || -z "$val" ]] \
          || die "bad $key: $val" ;;
      DDNS_URL)
        [[ "$val" =~ ^https?:// || -z "$val" ]] || die "DDNS_URL must start http(s)://" ;;
      DDNS_USER|DDNS_PASS|DDNS_TOKEN)
        : ;;
      LAN_CIDR|EXTRA_CIDRS|LAN6_CIDRS|EXTRA6_CIDRS)
        for c in ${val//,/ }; do
          valid_cidr "$c" || die "bad CIDR in $key: $c"
          # /0 means "always allow everything" — the gate would pass all
          # traffic unconditionally.
          [[ "$c" != "0.0.0.0/0" && "$c" != "::/0" ]] \
            || die "$key: /0 would allow the entire internet"
        done ;;
      IPV6_ENABLED|ALLOW_PERMANENT|PORTAL_WAN)
        [[ "$val" == "yes" || "$val" == "no" ]] || die "$key must be yes|no" ;;
      GATE_HTTP_PORT|GATE_HTTPS_PORT|GATE_HTTP_LISTEN|GATE_HTTPS_LISTEN)
        [[ "$val" =~ ^[0-9]+$ ]] && val=$((10#$val))
        valid_port "$val" || die "bad port for $key: $val"
        [[ "$val" != "54321" ]] || die "$key: 54321 is reserved for the admin UI" ;;
      FORWARD_MAP)
        IFS=',' read -ra _e <<< "$val"
        # Listen ports are claimed per transport — two entries may share a
        # port only when they occupy disjoint sockets (one tcp, one udp).
        # "both" expands to tcp+udp and collides with anything on that port.
        seen_lpp=' '
        for e in "${_e[@]}"; do
          [[ -z "$e" ]] && continue
          read -r lp tgt tp proto <<< "$(map_entry "$e")" \
            || die "bad FORWARD_MAP entry: $e"
          lp=$((10#$lp))   # canonical: '056690' collides with '56690'
          # The target reaches socat verbatim — constrain it to a real
          # host/IP token so a stray ';' or space can't form a broken or
          # surprising socat address.
          valid_host_or_ip "$tgt" || die "bad FORWARD_MAP target: $tgt"
          protos="$proto"; [[ "$proto" == "both" ]] && protos="tcp udp"
          for pp in $protos; do
            [[ "$seen_lpp" == *" $lp/$pp "* ]] \
              && die "FORWARD_MAP: listen port $lp/$pp is used twice"
            seen_lpp+="$lp/$pp "
          done
          check_listen_port "$lp" "$proto"
          valid_port "$tp" || die "bad target port: $tp"
          t="${tgt#[}"; t="${t%]}"
          valid_host_or_ip "$t" || die "bad target: $tgt"
        done ;;
      FORWARD_NAMES)
        # listen/proto=Name pairs parallel to FORWARD_MAP — display-only
        # metadata, never reaches socat.
        IFS=',' read -ra _n <<< "$val"
        for n in "${_n[@]}"; do
          [[ -z "$n" ]] && continue
          [[ "$n" =~ ^[0-9]+/(tcp|udp|both)= ]] \
            || die "bad FORWARD_NAMES key: $n"
          _nm="${n#*=}"
          [[ "$_nm" =~ ^[A-Za-z0-9]([A-Za-z0-9._ -]{0,38}[A-Za-z0-9])?$ ]] \
            || die "bad FORWARD_NAMES name: $_nm"
        done ;;
      CONF_VERSION)
        die "CONF_VERSION is managed by the package" ;;
      *)
        die "key not editable via admin UI: $key" ;;
    esac
    set_conf_var "$key" "$val"
    setkeys+=" $key"
    echo "set $key"
  done
  # Values are deliberately not logged — DDNS creds can flow through here.
  sysev conf-set "keys:$setkeys"
  map_after="$(grep -oP '^FORWARD_MAP="\K[^"]+' "$CONF" 2>/dev/null || true)"
  if [[ "$map_after" != "$map_before" ]]; then
    "$0" respawn-forwards || echo "WARNING: forward respawn failed" >&2
  fi
  ;;

vhost-save)
  name="${1:-}"
  [[ "$name" =~ ^[a-z0-9.-]+$ ]] || die "bad vhost name: $name"
  stage="$STAGE_DIR/${name}.conf"
  [[ -f "$stage" ]] || die "no staged file: $stage"
  # The Access Portal's own FQDN may not be claimed by a proxy vhost — it
  # would shadow the portal on the shared listener. Scan EVERY ServerName/
  # ServerAlias token: a conf can claim extra names beyond the first line.
  gh="$(grep -oP 'GATE_HOSTNAME="\K[^"]+' "$CONF" 2>/dev/null | tr 'A-Z' 'a-z' || true)"
  if [[ -n "$gh" ]]; then
    while read -r t; do
      [[ -n "$t" && "$t" == "$gh" ]] \
        && die "vhost names $t — collides with GATE_HOSTNAME (the Access Portal)"
    done < <(grep -oiP '^\s*Server(?:Name|Alias)\s+\K.*' "$stage" \
             | tr 'A-Z' 'a-z' | tr -s ' \t' '\n\n' || true)
  fi
  mkdir -p "$VHOSTS_DIR"
  # Enable from the STAGED copy first and configtest before persisting: a
  # conf that lands in $VHOSTS_DIR is re-linked by entrypoint on every boot,
  # and one broken file there previously took down every custom vhost.
  ln -sfn "$stage" "/etc/apache2/sites-enabled/${name}.conf"
  if ! ct_out="$(apachectl configtest 2>&1)"; then
    rm -f "/etc/apache2/sites-enabled/${name}.conf"
    # A previous working conf under this name keeps running.
    [[ -f "$VHOSTS_DIR/${name}.conf" ]] \
      && ln -sfn "$VHOSTS_DIR/${name}.conf" "/etc/apache2/sites-enabled/${name}.conf"
    # The first Syntax error line names the culprit file — it may be a
    # DIFFERENT enabled conf (configtest is global), not necessarily $name.
    first="$(printf '%s\n' "$ct_out" | grep -m1 -A1 'Syntax error' | tr '\n' ' ' || true)"
    die "configtest failed — vhost NOT enabled.${first:+ $first}"
  fi
  cp "$stage" "$VHOSTS_DIR/${name}.conf"
  ln -sfn "$VHOSTS_DIR/${name}.conf" "/etc/apache2/sites-enabled/${name}.conf"
  sysev vhost "saved $name"
  if ! apachectl graceful; then
    die "vhost $name saved + enabled, but the running server failed to reload — restart the container"
  fi
  echo "vhost $name enabled"
  ;;

vhost-del)
  name="${1:-}"
  [[ "$name" =~ ^[a-z0-9.-]+$ ]] || die "bad vhost name: $name"
  rm -f "/etc/apache2/sites-enabled/${name}.conf" "$VHOSTS_DIR/${name}.conf"
  if ! apachectl configtest >/dev/null 2>&1 || ! apachectl graceful; then
    # The conf is gone on disk but the running server keeps the old config —
    # the vhost can remain live until a restart.
    echo "WARNING: $name deleted on disk, but the running server failed to reload — it may still answer until restart" >&2
  fi
  sysev vhost "deleted $name"
  echo "vhost $name removed"
  ;;

apache-reload)
  apachectl configtest >/dev/null || die "configtest failed"
  apachectl graceful
  ;;

job-run)
  jid="${1:-}"
  [[ "$jid" =~ ^[a-z0-9-]+$ ]] || die "bad job id"
  req="$JOBS_DIR/$jid.req"; log="$JOBS_DIR/$jid.log"; st="$JOBS_DIR/$jid.status"
  [[ -f "$req" ]] || die "no job request: $req"
  type="$(head -1 "$req")"
  # Validation failures mark the job failed rather than leaving it queued.
  jdie() { echo "failed:validation" > "$st"; die "$@"; }
  rc=0
  case "$type" in
    certbot)
      mapfile -t args < "$JOBS_DIR/$jid.args"
      # Re-validate argv at the root boundary: allowlisted flags only, and
      # value flags constrained by charset. Never sh -c.
      i=0
      while [[ $i -lt ${#args[@]} ]]; do
        a="${args[$i]}"
        case "$a" in
          run|certonly|renew|certificates|delete)
            i=$((i+1)) ;;   # positional subcommands
          -d|--domains|-m|--email|--cert-name|--server|--rsa-key-size|--key-type|--webroot-path|-w|--http-01-port)
            v="${args[$((i+1))]:-}"
            [[ "$v" =~ ^[A-Za-z0-9@._:/,-]+$ ]] || jdie "bad value for $a: $v"
            i=$((i+2)) ;;
          # -i/--installer, -a/--authenticator and --redirect are refused:
          # certbot must never act as installer — it rewrites the generated
          # vhosts on :443, which GateD regenerates on every boot anyway.
          --apache|--staging|--dry-run|--force-renewal|--keep|--expand|--non-interactive|-n|--agree-tos|--no-eff-email|--register-unsafely-without-email|-q|--quiet|--reuse-key|--no-redirect|--no-verify-ssl|--no-random-sleep)
            i=$((i+1)) ;;
          *) jdie "flag not allowed: $a" ;;
        esac
      done
      echo "running" > "$st"
      (
        # delete/certificates touch local storage only — opening the HTTP
        # listener to the world for them is needless exposure.
        need_mm=1
        case "${args[0]:-}" in delete|certificates) need_mm=0 ;; esac
        [[ $need_mm == 1 ]] && "$SBIN/whitelist-maint-mode.sh" start
        certbot "${args[@]}"
        rc=$?
        [[ $need_mm == 1 ]] && "$SBIN/whitelist-maint-mode.sh" end
        exit $rc
      ) >> "$log" 2>&1 || rc=$?
      # certbot's josepy error handler masks the real ACME error behind
      # "AttributeError: can't set attribute" — surface the actual detail
      # (handles \" escapes; empty extraction must not trip set -e).
      if [[ $rc -ne 0 ]]; then
        detail="$(grep -oP '"detail": ?"\K(?:\\.|[^"])*' /var/log/letsencrypt/letsencrypt.log 2>/dev/null \
            | tail -1 | sed 's/\\"/"/g' || true)"
        [[ -n "$detail" ]] && echo "ACME error: $detail" >> "$log"
      fi
      # certonly never runs certbot's deploy hooks — the shared sweep fixes
      # gate + vhost cert links, best effort, after every successful job.
      if [[ $rc -eq 0 ]]; then
        bash "$SBIN/cert-relink.sh" >>"$log" 2>&1 || true
      fi
      ;;
    cron-run)
      # "Run now" from the Cron page — same allowlist as the managed jobs.
      mapfile -t args < "$JOBS_DIR/$jid.args"
      case "${args[0]:-}" in
        update-cdn-whitelist.sh|ddns-update.sh|security-update.sh|cert-relink.sh|log-guard.sh)
          cmd=("/usr/local/sbin/${args[0]}") ;;
        logrotate) cmd=(/usr/sbin/logrotate /etc/logrotate.d/gated) ;;
        *) jdie "script not allowed: ${args[0]:-}" ;;
      esac
      echo "running" > "$st"
      "${cmd[@]}" >> "$log" 2>&1 || rc=$?
      ;;
    *) jdie "unknown job type: $type" ;;
  esac
  [[ $rc -eq 0 ]] && echo "done" > "$st" || echo "failed:$rc" > "$st"
  sysev job "$type ($jid) finished rc=$rc"
  exit "$rc"
  ;;

cron-get)
  crontab -l 2>/dev/null || true
  ;;

cron-set)
  stage="${1:-}"
  [[ "$stage" == "$STAGE_DIR/"* && -f "$stage" ]] || die "stage file must be under $STAGE_DIR"
  crontab "$stage"
  # The cron spool isn't under /config — keep a copy so the entrypoint can
  # restore the UI-saved schedule after a recreate.
  mkdir -p "$CONFIG_DIR/state"
  cp "$stage" "$CONFIG_DIR/state/crontab.saved"
  sysev cron "crontab installed ($(wc -l < "$stage") lines)"
  echo "crontab installed + persisted ($(wc -l < "$stage") lines)"
  ;;

cdn-wipe)
  # Remove the tagged CDN edge allow rules (v4+v6). Runs when the admin
  # turns off internet exposure for the Access Portal — without these rules
  # the CDN can no longer reach the portal at all.
  # Also drop RemoteIPHeader so the real-IP header can never be honored
  # without a populated trusted-proxy list.
  cat > "$CONFIG_DIR/cdn-remoteip.conf" <<'EOF'
# Intentionally empty — update-cdn-whitelist.sh writes RemoteIPHeader +
# RemoteIPTrustedProxyList here when CDN edge ranges are applied.
EOF
  for cmd in iptables ip6tables; do
    "${cmd}-save" 2>/dev/null | \
      awk -v cmt="(CDN|CF)-HTTP-HTTPS" '$0 ~ cmt { sub(/^-A/, cmd " -D"); print }' cmd="$cmd" | \
      bash || true
  done
  sysev firewall "CDN edge rules wiped (portal exposure off)"
  echo "CDN edge allow rules removed"
  ;;

ddns-run)
  # Manual trigger path — bypasses the DDNS_ENABLED master switch (that one
  # gates the scheduled cron pass only).
  exec /usr/local/sbin/ddns-update.sh --manual "$@"
  ;;

ddns-add)
  # ddns-add provider hostnames zone user pass token url
  prov="${1:-}"; hosts="${2:-}"; zone="${3:-}"; user="${4:-}"
  pass="${5:-}"; token="${6:-}"; url="${7:-}"
  [[ "$prov" =~ ^(cloudflare|dyndns|duckdns|desec|custom)$ ]] \
    || die "provider must be cloudflare|dyndns|duckdns|desec|custom"
  [[ "$hosts" =~ ^[A-Za-z0-9]([A-Za-z0-9._*-]*[A-Za-z0-9])?(,[A-Za-z0-9._*-]+)*$ ]] \
    || die "bad hostname list: $hosts (comma-separated DNS names)"
  [[ -z "$zone" || "$zone" =~ ^[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?$ ]] \
    || die "bad zone: $zone"
  [[ -z "$url" || "$url" =~ ^https?:// ]] || die "url must start http(s)://"
  for f in "$prov" "$hosts" "$zone" "$user" "$pass" "$token" "$url"; do
    [[ "$f" != *$'\t'* && "$f" != *$'\n'* ]] || die "fields may not contain tabs or newlines"
  done
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
    "$prov" "$hosts" "$zone" "$user" "$pass" "$token" "$url" >> "$DDNS_ENTRIES"
  chmod 0600 "$DDNS_ENTRIES"
  sysev ddns "entry added ($prov $hosts)"
  echo "ddns entry added ($prov $hosts)"
  ;;

ddns-del)
  n="${1:-}"
  [[ "$n" =~ ^[0-9]+$ ]] || die "usage: ddns-del <entry-number>"
  total=$(grep -c . "$DDNS_ENTRIES" 2>/dev/null || true); total="${total:-0}"
  [[ "$n" -ge 1 && "$n" -le "$total" ]] || die "entry $n out of range (1-$total)"
  # delete the n-th non-blank line — matches the numbering ddns-list prints
  awk -v n="$n" 'NF{c++} !(NF && c==n)' "$DDNS_ENTRIES" > "$DDNS_ENTRIES.tmp"
  cat "$DDNS_ENTRIES.tmp" > "$DDNS_ENTRIES"; rm -f "$DDNS_ENTRIES.tmp"
  sysev ddns "entry $n removed"
  echo "ddns entry $n removed"
  ;;

ddns-list)
  if [[ -f "$DDNS_ENTRIES" ]]; then
    i=0
    # read the tab-separated store through a non-whitespace separator —
    # IFS=tab collapses empty fields and shifts the columns.
    while IFS='|' read -r prov hosts zone user pass token url; do
      [[ -z "$prov" || "$prov" == \#* ]] && continue
      i=$((i+1))
      ps="-"; [[ -n "$pass" ]] && ps="set"
      tk="-"; [[ -n "$token" ]] && tk="set"
      printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
        "$i" "$prov" "$hosts" "$zone" "$user" "$ps" "$tk" "$url"
    done < <(tr '\t' '|' < "$DDNS_ENTRIES")
  fi
  ;;

admin-cert)
  # Generate (or with "force", regenerate) the admin UI self-signed cert.
  certd="$CONFIG_DIR/certs"; mkdir -p "$certd"
  if [[ "${1:-}" == "force" || ! -f "$certd/admin.crt" || ! -f "$certd/admin.key" ]]; then
    ip="$(ip -4 -o addr show dev eth0 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | head -1 || true)"
    san="DNS:$(hostname),DNS:gate-admin.local"
    [[ -n "$ip" ]] && san="$san,IP:$ip"
    openssl req -x509 -newkey rsa:2048 -sha256 -days 3650 -nodes \
      -subj "/CN=gated-admin" -addext "subjectAltName=$san" \
      -keyout "$certd/admin.key" -out "$certd/admin.crt" >/dev/null 2>&1
    chmod 0600 "$certd/admin.key"
    pidof apache2 >/dev/null 2>&1 && apachectl graceful || true
    sysev cert "admin cert regenerated"
    echo "admin cert regenerated"
  else
    echo "cert exists — use 'admin-cert force' to regenerate"
  fi
  ;;

gate-pass)
  user="${1:-}"; pass="${2:-}"
  user="${user,,}"   # usernames are canonical lowercase
  [[ "$user" =~ ^[a-zA-Z0-9._@+-]+$ ]] || die "bad username"
  [[ -n "$pass" ]] || die "empty password"
  # Password changes only — this is the portal self-service path, and an
  # upsert would silently mint new credentials. Creation belongs to the
  # admin UI's gc_save flow.
  [[ -f "$HTPASSWD" ]] && grep -q "^${user}:" "$HTPASSWD" \
    || die "no gate credential named $user"
  htpasswd -bB "$HTPASSWD" "$user" "$pass" >/dev/null
  chmod 0640 "$HTPASSWD"; chown root:www-data "$HTPASSWD" 2>/dev/null || true
  sysev auth "gate credential updated for $user"
  echo "gate credentials updated for $user"
  ;;

restart)
  conf_preflight
  apachectl configtest >/dev/null 2>&1 || die "apache configtest failed — refusing restart"
  bash -n "$SBIN/setup-whitelist-firewall.sh" || die "firewall script broken"
  mkdir -p "$(dirname "$RESTART_FLAG")"
  date -Is > "$RESTART_FLAG"
  pid1="$(cat /proc/1/comm 2>/dev/null || true)"
  if [[ "$pid1" == "apache2" ]]; then
    # Container path: apache2 IS PID1 (entrypoint execs it). TERM stops the
    # container and the compose restart policy revives it.
    sysev restart "UI-triggered container restart (TERM to apache2 PID1)"
    echo "preflight OK — restarting container"
    kill -TERM 1
  elif command -v systemctl >/dev/null 2>&1 && systemctl list-unit-files apache2.service 2>/dev/null | grep -q apache2; then
    # Bare-metal path: PID1 is systemd — TERMing it would be ignored at best.
    sysev restart "UI-triggered Apache restart (systemd)"
    systemctl restart apache2
    echo "apache2 restarted via systemd"
  else
    # Fallback: PID1 is neither apache2 nor systemd (docker without a
    # restart-capable layout). TERM the apache2 master from its pid file —
    # whatever runs the foreground server exits once it dies.
    master="$(cat /run/apache2/apache2.pid 2>/dev/null || pgrep -xo apache2 || true)"
    [[ -n "$master" ]] || die "apache2 is not running"
    sysev restart "UI-triggered restart (TERM to apache2 master $master)"
    kill -TERM "$master"
    echo "apache2 master signalled ($master)"
  fi
  ;;

wl-list)
  # Raw WHITELIST rules — the UI parses -s and the --comment tag itself.
  iptables -S WHITELIST 2>/dev/null || true
  [[ -x /usr/sbin/ip6tables ]] && ip6tables -S WHITELIST 2>/dev/null || true
  ;;

api-key-gen)
  # Exactly one key at a time: the portal stores only its SHA-256, the raw
  # key is printed here once and never recoverable afterwards.
  kf="$CONFIG_DIR/state/api-key.sha256"
  [[ -f "$kf" ]] && die "an API key already exists — delete it first (api-key-del)"
  key="$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')"
  mkdir -p "$CONFIG_DIR/state"
  printf '%s\n' "$(printf '%s' "$key" | sha256sum | awk '{print $1}')" > "$kf"
  chmod 0644 "$kf"
  sysev api-key "generated (sha256 stored)"
  echo "$key"
  ;;

api-key-del)
  rm -f "$CONFIG_DIR/state/api-key.sha256"
  sysev api-key "deleted"
  echo "API key deleted"
  ;;

api-key-status)
  [[ -f "$CONFIG_DIR/state/api-key.sha256" ]] && echo "exists" || echo "none"
  ;;

backup-stream)
  # tar.gz of /config to stdout — streamed to the browser without staging a
  # file on disk. Same exclusions as backup-make (and restore strips them
  # again defensively anyway).
  sysev backup "streamed to browser"
  tar -czf - -C "$CONFIG_DIR" \
    --exclude='./auth/admin.passwd' \
    --exclude='./logs' --exclude='./sessions' \
    --exclude='./jobs' --exclude='./stage' \
    . || die "tar failed"
  ;;

backup-make)
  # Archives /config minus runtime-only dirs and the admin password —
  # restoring never clobbers the login currently in use.
  name="$(basename "${1:-}")"
  [[ "$name" =~ ^[A-Za-z0-9._-]+\.tar\.gz$ ]] || die "backup name must end in .tar.gz"
  tar -czf "$STAGE_DIR/$name" -C "$CONFIG_DIR" \
    --exclude='./auth/admin.passwd' \
    --exclude='./logs' --exclude='./sessions' \
    --exclude='./jobs' --exclude='./stage' \
    . || die "tar failed"
  sysev backup "archive written $name"
  echo "backup written: $STAGE_DIR/$name"
  ;;

backup-restore)
  name="$(basename "${1:-}")"
  src="$STAGE_DIR/$name"
  [[ -f "$src" ]] || die "no staged backup named $name"
  tar -tzf "$src" >/dev/null 2>&1 || die "not a valid tar.gz"
  members="$(tar -tzf "$src")"
  # Sanity: must look like a gate backup and contain no path escapes.
  # Accepts the pre-rebrand conf name too — restores stay compatible.
  grep -qE '^\.?/?(gated|cloudflare-gate)\.conf$' <<<"$members" \
    || die "archive lacks a gate conf — not a GateD backup"
  grep -Eq '(^|/)\.\.|^/' <<<"$members" && die "archive contains unsafe paths"
  tmp="$(mktemp -d)"
  tar -xzf "$src" -C "$tmp" || { rm -rf "$tmp"; die "extract failed"; }
  # Normalize an old-name conf to gated.conf so the rebrand migration
  # (which only fires when gated.conf is absent) doesn't undo the restore.
  [[ -f "$tmp/cloudflare-gate.conf" ]] && mv "$tmp/cloudflare-gate.conf" "$tmp/gated.conf"
  # Belt-and-suspenders: even a hand-built archive may not replace the
  # current admin password.
  rm -f "$tmp/auth/admin.passwd"
  rm -rf "$tmp/logs" "$tmp/sessions" "$tmp/jobs" "$tmp/stage" 2>/dev/null || true
  cp -a "$tmp/." "$CONFIG_DIR/" || { rm -rf "$tmp"; die "copy failed"; }
  rm -rf "$tmp" "$src"
  apachectl graceful 2>/dev/null || true
  sysev backup "restored $name"
  echo "restored $name — restart the container to fully apply"
  ;;

wl-add)
  ip="${1:-}"; dur="${2:-}"
  [[ -n "$ip" && -n "$dur" ]] || die "wl-add needs <ip> <duration>"
  valid_cidr "$ip" || die "bad IP/CIDR: $ip"
  # Duration feeds `date -d "now + X"` and `at now + X` — constrain charset.
  [[ "$dur" =~ ^[0-9]+\ ?(s|sec|secs|second|seconds|m|min|mins|minute|minutes|h|hr|hrs|hour|hours|d|day|days|w|week|weeks|month|months|y|year|years)$ ]] \
    || die "bad duration: $dur (e.g. 30m, 12h, 7 days)"
  # GNU date/at reject bare unit letters (2h, 30m) — expand to long form.
  dur="$(sed -E 's/^([0-9]+) ?s(ec|ecs|econd|econds)?$/\1 seconds/;
                 s/^([0-9]+) ?m(in|ins|inute|inutes)?$/\1 minutes/;
                 s/^([0-9]+) ?h(r|rs|our|ours)?$/\1 hours/;
                 s/^([0-9]+) ?d(ay|ays)?$/\1 days/;
                 s/^([0-9]+) ?w(eek|eeks)?$/\1 weeks/;
                 s/^([0-9]+) ?y(ear|ears)?$/\1 years/' <<< "$dur")"
  exec "$SBIN/ip-whitelist.sh" add "$ip" "$dur"
  ;;

wl-perm)
  ip="${1:-}"
  [[ -n "$ip" ]] || die "wl-perm needs <ip>"
  valid_cidr "$ip" || die "bad IP/CIDR: $ip"
  exec "$SBIN/ip-whitelist.sh" permanent "$ip"
  ;;

wl-del)
  ip="${1:-}"
  [[ -n "$ip" ]] || die "wl-del needs <ip>"
  valid_cidr "$ip" || die "bad IP/CIDR: $ip"
  exec "$SBIN/ip-whitelist.sh" remove "$ip"
  ;;

status)
  echo "debian=$(cat /etc/debian_version 2>/dev/null || echo '?')"
  echo "apache=$(apache2 -v 2>/dev/null | head -1 | grep -oP '[\d.]+' | head -1 || echo '?')"
  echo "certbot=$(certbot --version 2>/dev/null | grep -oP '[\d.]+' | head -1 || echo '?')"
  echo "image_build=$(cat /etc/gated-build 2>/dev/null || echo 'unknown')"
  # /proc/uptime is the HOST kernel's — container age = uptime minus the
  # jiffies PID1 has been running (field 22 of /proc/1/stat, 100 Hz).
  _up=$(cut -d. -f1 /proc/uptime); _jiffies=$(awk '{print $22}' /proc/1/stat)
  echo "uptime=$(( _up - _jiffies/100 ))s"
  echo "rules_v4=$(iptables -S WHITELIST 2>/dev/null | grep -c '^-A' || echo 0)"
  _tl=/var/lib/gated/timed.list; _pl=/var/lib/gated/permanent.list
  echo "timed_entries=$([[ -f $_tl ]] && wc -l < $_tl || echo 0)"
  echo "permanent_entries=$([[ -f $_pl ]] && wc -l < $_pl || echo 0)"
  if [[ -f "$CONFIG_DIR/certs/admin.crt" ]]; then
    echo "admin_cert_expiry=$(openssl x509 -enddate -noout -in "$CONFIG_DIR/certs/admin.crt" 2>/dev/null | cut -d= -f2)"
    echo "admin_cert_fp=$(openssl x509 -fingerprint -sha256 -noout -in "$CONFIG_DIR/certs/admin.crt" 2>/dev/null | cut -d= -f2)"
  fi
  ;;

*)
  die "unknown subcommand: $cmd"
  ;;
esac
