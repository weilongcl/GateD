#!/usr/bin/env bash
# tcp-forward-setup.sh — install socat-based TCP passthrough units.
#
# Usage: tcp-forward-setup.sh [ip:port|listen:ip:port,...]
# Reads FORWARD_MAP from /etc/gated.conf when no args are given.
# Each ip:port pair gets its own target — different ports may forward to
# different backends.
#
# Writes four systemd template units:
#   tcp-forward@.service   IPv4 TCP listener
#   tcp-forward6@.service  IPv6 TCP listener (only enabled when IPV6_ENABLED=yes)
#   udp-forward@.service / udp-forward6@.service  same for entries with a
#   /udp or /both proto suffix
# The units exec tcp-forward-run.sh, which resolves the per-port target
# from FORWARD_MAP at service start.
#
# No firewall changes are needed: the WHITELIST chain ACCEPTs whitelisted
# sources on any port and everyone else falls through to INPUT DROP.
set -euo pipefail

CONF="/etc/gated.conf"
FORWARD_MAP=""
IPV6_ENABLED="no"
# shellcheck source=/dev/null
[[ -f "$CONF" ]] && source "$CONF"

[[ $# -ge 1 ]] && FORWARD_MAP="$1"

if [[ -z "$FORWARD_MAP" ]]; then
  echo "Usage: $0 [ip:port|listen:ip:port,...]" >&2
  echo "  or set FORWARD_MAP in $CONF" >&2
  exit 1
fi

if [[ "$(id -u)" -ne 0 ]]; then
  echo "Run as root: sudo $0" >&2
  exit 1
fi

if ! command -v socat >/dev/null 2>&1; then
  echo "Installing socat..."
  apt-get update -qq
  apt-get install -y socat
fi

UNIT4="/etc/systemd/system/tcp-forward@.service"
UNIT6="/etc/systemd/system/tcp-forward6@.service"

cat > "$UNIT4" <<EOF
[Unit]
Description=TCP4 passthrough port %i (target from FORWARD_MAP)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/sbin/tcp-forward-run.sh %i 4
Restart=always
RestartSec=2
DynamicUser=yes
ProtectSystem=strict
PrivateTmp=yes
NoNewPrivileges=yes

[Install]
WantedBy=multi-user.target
EOF

cat > "$UNIT6" <<EOF
[Unit]
Description=TCP6 passthrough port %i (target from FORWARD_MAP)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/sbin/tcp-forward-run.sh %i 6
Restart=always
RestartSec=2
DynamicUser=yes
ProtectSystem=strict
PrivateTmp=yes
NoNewPrivileges=yes

[Install]
WantedBy=multi-user.target
EOF

UUNIT4="/etc/systemd/system/udp-forward@.service"
UUNIT6="/etc/systemd/system/udp-forward6@.service"

cat > "$UUNIT4" <<EOF
[Unit]
Description=UDP4 passthrough port %i (target from FORWARD_MAP)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/sbin/tcp-forward-run.sh %i 4 udp
Restart=always
RestartSec=2
DynamicUser=yes
ProtectSystem=strict
PrivateTmp=yes
NoNewPrivileges=yes

[Install]
WantedBy=multi-user.target
EOF

cat > "$UUNIT6" <<EOF
[Unit]
Description=UDP6 passthrough port %i (target from FORWARD_MAP)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/sbin/tcp-forward-run.sh %i 6 udp
Restart=always
RestartSec=2
DynamicUser=yes
ProtectSystem=strict
PrivateTmp=yes
NoNewPrivileges=yes

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload

IFS=',' read -ra ENTRIES <<< "$FORWARD_MAP"
for e in "${ENTRIES[@]}"; do
  [[ -z "$e" ]] && continue
  PROTO="tcp"
  if [[ "$e" == */* ]]; then
    PROTO="${e##*/}"; e="${e%/*}"
    [[ "$PROTO" == tcp || "$PROTO" == udp || "$PROTO" == both ]] || {
      echo "WARNING: bad proto suffix in FORWARD_MAP entry: $e/$PROTO" >&2; continue; }
  fi
  if [[ "$e" =~ ^([0-9]+):(.+):([0-9]+)$ ]]; then
    PORT="${BASH_REMATCH[1]}"; TARGET="${BASH_REMATCH[2]}"; TPORT="${BASH_REMATCH[3]}"
  elif [[ "$e" =~ ^(.+):([0-9]+)$ ]]; then
    PORT="${BASH_REMATCH[2]}"; TARGET="${BASH_REMATCH[1]}"; TPORT="${BASH_REMATCH[2]}"
  else
    echo "WARNING: skipping unparsable FORWARD_MAP entry: $e" >&2; continue
  fi
  [[ "$PORT" == "54321" ]] && { echo "ERROR: port $PORT is reserved for the admin UI" >&2; exit 1; }

  if [[ "$PROTO" != "udp" ]]; then
    systemctl enable --now "tcp-forward@${PORT}.service"
    echo "Enabled tcp-forward@${PORT}.service -> ${TARGET}:${TPORT}"
    if [[ "$IPV6_ENABLED" == "yes" ]]; then
      systemctl enable --now "tcp-forward6@${PORT}.service"
      echo "Enabled tcp-forward6@${PORT}.service -> ${TARGET}:${TPORT}"
    fi
  fi
  if [[ "$PROTO" != "tcp" ]]; then
    systemctl enable --now "udp-forward@${PORT}.service"
    echo "Enabled udp-forward@${PORT}.service -> ${TARGET}:${TPORT}"
    if [[ "$IPV6_ENABLED" == "yes" ]]; then
      systemctl enable --now "udp-forward6@${PORT}.service"
      echo "Enabled udp-forward6@${PORT}.service -> ${TARGET}:${TPORT}"
    fi
  fi

  # Warn (don't fail) if the backend isn't answering on the target port
  TBARE="${TARGET#[}"; TBARE="${TBARE%]}"
  if ! timeout 2 bash -c "</dev/tcp/${TBARE}/${TPORT}" 2>/dev/null; then
    echo "WARNING: ${TBARE}:${TPORT} is not accepting connections - check the backend service."
  fi
done

echo
echo "Done. Traffic flow is now:"
echo "  WAN -> router NAT -> this host -> socat -> per-port targets"
echo
echo "Non-whitelisted source IPs are dropped by the WHITELIST chain before"
echo "reaching socat, identical to the HTTP/S tier."
echo
echo "REMINDER: repoint the router NAT rules for these ports to this host's"
echo "LAN IP, otherwise the direct WAN->backend path stays open and"
echo "bypasses the gate."
