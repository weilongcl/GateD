#!/usr/bin/env bash
# update-config.sh — manage the running configuration after install:
#
#   port add <ip:port> [ip:port...] forward TCP port(s) — per-port targets
#   port remove <port> [port...]    stop forwarding TCP port(s)
#   ip add <cidr> [cidr...]         permanently whitelist CIDR(s) (survives reboot)
#   ip remove <cidr> [cidr...]      remove permanent whitelist entries
#
# The static LAN ranges defined in /etc/gated.conf (LAN_CIDR,
# EXTRA_CIDRS, LAN6_CIDRS, EXTRA6_CIDRS) are protected: `ip remove` refuses
# them, so the LAN /16 can't be accidentally un-whitelisted.
set -euo pipefail

CONF="/etc/gated.conf"
SBIN="/usr/local/sbin"

LAN_CIDR="192.168.0.0/16"
EXTRA_CIDRS=""
LAN6_CIDRS="fe80::/10"
EXTRA6_CIDRS=""
FORWARD_MAP=""
# shellcheck source=/dev/null
[[ -f "$CONF" ]] && source "$CONF"

# The static CIDR lists accept commas too — normalize to spaces once.
LAN_CIDR="${LAN_CIDR//,/ }";   EXTRA_CIDRS="${EXTRA_CIDRS//,/ }"
LAN6_CIDRS="${LAN6_CIDRS//,/ }"; EXTRA6_CIDRS="${EXTRA6_CIDRS//,/ }"

die()  { echo "ERROR: $*" >&2; exit 1; }
warn() { echo "WARNING: $*" >&2; }

usage() {
  cat >&2 <<'EOF'
Usage:
  update-config.sh port add <ip:port|listen:ip:port>[/tcp|/udp|/both] [...]
      forward TCP (default), UDP, or both — each entry may target a different
      host; the triple form renumbers the listen
      port (e.g. 56690:192.168.1.1:6690 listens on 56690, dials :6690)
  update-config.sh port remove <listen-port> [...]  stop forwarding port(s)
  update-config.sh ip add <cidr> [cidr...]        permanently whitelist CIDR(s)
  update-config.sh ip remove <cidr> [cidr...]     remove permanent whitelist
EOF
  exit 1
}

RESERVED_PORTS="54321"   # admin UI port — never a forward destination

# listen_port <entry> -> echoes the port this host listens on for the entry.
listen_port() {
  local e="${1%/*}"   # strip optional /tcp|udp|both proto suffix
  if [[ "$e" =~ ^([0-9]+):(.+):([0-9]+)$ ]]; then
    echo "${BASH_REMATCH[1]}"
  elif [[ "$e" =~ ^(.+):([0-9]+)$ ]]; then
    echo "${BASH_REMATCH[2]}"
  else
    return 1
  fi
}

systemd_ok() { [[ -d /run/systemd/system ]] && command -v systemctl >/dev/null 2>&1; }

set_conf_var() {
  local key="$1" val="$2"
  if grep -q "^${key}=" "$CONF"; then
    # --follow-symlinks: plain sed -i would replace the /etc -> /config
    # link with a regular file, orphaning conf writes on the next recreate.
    sed -i --follow-symlinks "s|^${key}=.*|${key}=\"${val}\"|" "$CONF"
  else
    echo "${key}=\"${val}\"" >> "$CONF"
  fi
}

canonical() {
  python3 - "$1" <<'PY' 2>/dev/null
import ipaddress, sys
try:
    print(ipaddress.ip_network(sys.argv[1], strict=False))
except ValueError:
    sys.exit(1)
PY
}

[[ "$(id -u)" -eq 0 ]] || die "Run as root: sudo $0 ..."
[[ -f "$CONF" ]] || die "$CONF not found — is gated installed?"
[[ $# -ge 3 ]] || usage

KIND="$1"; OP="$2"; shift 2
{ [[ "$KIND" == "port" || "$KIND" == "ip" ]] && [[ "$OP" == "add" || "$OP" == "remove" ]]; } || usage

# ------------------------------------------------------------------- ports
if [[ "$KIND" == "port" ]]; then
  IFS=',' read -ra ENTRIES <<< "$FORWARD_MAP"

  if [[ "$OP" == "add" ]]; then
    for pair in "$@"; do
      P="$(listen_port "$pair")" || die "Invalid ip:port / listen:ip:port entry: $pair"
      [[ "$P" =~ ^[0-9]+$ && "$P" -ge 1 && "$P" -le 65535 ]] \
        || die "Invalid listen port in: $pair"
      for r in $RESERVED_PORTS; do
        [[ "$P" == "$r" ]] && die "Port $P is reserved for the admin UI"
      done
      case "$P" in
        80|443) warn "Forwarding port $P will break the gate's own listener" ;;
      esac
      # Replace any existing mapping for this listen port, else append.
      replaced=0
      for i in "${!ENTRIES[@]}"; do
        if [[ "$(listen_port "${ENTRIES[$i]}")" == "$P" ]]; then
          ENTRIES[$i]="$pair"; replaced=1; break
        fi
      done
      [[ $replaced -eq 0 ]] && ENTRIES+=("$pair")
      echo "Mapped listen $P -> $pair"
    done
  else
    for p in "$@"; do
      [[ "$p" =~ ^[0-9]+$ ]] || die "Invalid port: $p"
      for i in "${!ENTRIES[@]}"; do
        [[ "$(listen_port "${ENTRIES[$i]}")" == "$p" ]] && unset "ENTRIES[$i]"
      done
      if systemd_ok; then
        systemctl disable --now "tcp-forward@${p}.service" "tcp-forward6@${p}.service" \
          "udp-forward@${p}.service" "udp-forward6@${p}.service" 2>/dev/null || true
      fi
      echo "Stopped forwarding for listen port $p"
    done
  fi

  NEWMAP="$(IFS=,; echo "${ENTRIES[*]:-}")"
  set_conf_var FORWARD_MAP "$NEWMAP"
  echo "FORWARD_MAP now: ${NEWMAP:-<none>}"

  if [[ "$OP" == "add" && -n "$NEWMAP" ]]; then
    if systemd_ok; then
      "$SBIN/tcp-forward-setup.sh" "$NEWMAP"
    else
      warn "systemd not running — config updated; enable units when systemd is available:"
      echo "  tcp-forward-setup.sh '$NEWMAP'"
    fi
  fi
  exit 0
fi

# --------------------------------------------------------------------- ips
for cidr in "$@"; do
  CANON="$(canonical "$cidr")" || die "Invalid IP or CIDR: $cidr"

  if [[ "$OP" == "remove" ]]; then
    # Protect static ranges — removing the LAN /16 would lock out local admin.
    for static in $LAN_CIDR $EXTRA_CIDRS $LAN6_CIDRS $EXTRA6_CIDRS; do
      SCANON="$(canonical "$static")" || continue
      if [[ "$SCANON" == "$CANON" ]]; then
        die "Refusing to remove static range $static (defined in $CONF). Edit the config file instead."
      fi
    done
    "$SBIN/ip-whitelist.sh" remove "$CANON"
  else
    "$SBIN/ip-whitelist.sh" permanent "$CANON"
  fi
done
