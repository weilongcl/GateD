#!/usr/bin/env bash
# tcp-forward-run.sh — ExecStart helper for tcp-forward@.service /
# tcp-forward6@.service, and the container's forward spawner. $1 is the
# LISTEN port; the target is resolved from FORWARD_MAP in
# /etc/gated.conf. Map entries are either "ip:port" (listen ==
# target port) or "listen:ip:port" triples (external renumbering, e.g.
# 56690 -> 192.168.1.1:6690). Re-reading the map per connection would be
# wrong — it's read once at start, so listeners are restarted after edits.
set -euo pipefail

CONF="/etc/gated.conf"
FORWARD_MAP=""
# shellcheck source=/dev/null
[[ -f "$CONF" ]] && source "$CONF"

PORT="${1:-}"
FAM="${2:-4}"
PROTO="${3:-tcp}"
[[ "$PORT" =~ ^[0-9]+$ ]] || { echo "usage: $0 <listen-port> [4|6] [tcp|udp]" >&2; exit 1; }
[[ "$PROTO" == tcp || "$PROTO" == udp ]] || { echo "bad proto: $PROTO" >&2; exit 1; }

TARGET=""; TARGET_PORT=""
IFS=',' read -ra ENTRIES <<< "$FORWARD_MAP"
for e in "${ENTRIES[@]}"; do
  lp="" ; tgt=""; tp=""
  e="${e%/*}"   # strip optional /tcp|udp|both proto suffix
  if [[ "$e" =~ ^([0-9]+):(.+):([0-9]+)$ ]]; then
    lp="${BASH_REMATCH[1]}"; tgt="${BASH_REMATCH[2]}"; tp="${BASH_REMATCH[3]}"
  elif [[ "$e" =~ ^(.+):([0-9]+)$ ]]; then
    lp="${BASH_REMATCH[2]}"; tgt="${BASH_REMATCH[1]}"; tp="${BASH_REMATCH[2]}"
  else
    continue
  fi
  if [[ "$lp" == "$PORT" ]]; then
    TARGET="$tgt"; TARGET_PORT="$tp"; break
  fi
done

[[ -n "$TARGET" ]] || { echo "no target for listen port $PORT in FORWARD_MAP ($CONF)" >&2; exit 1; }

# Strip [] from bracketed v6 targets for the family test.
bare="${TARGET#[}"; bare="${bare%]}"
if [[ "$PROTO" == udp ]]; then
  if [[ "$bare" == *:* ]]; then
    DEST="UDP6:[${bare}]:${TARGET_PORT}"
  else
    DEST="UDP4:${bare}:${TARGET_PORT}"
  fi
  exec /usr/bin/socat -d -d "UDP${FAM}-LISTEN:${PORT},fork,reuseaddr" "$DEST"
fi

if [[ "$bare" == *:* ]]; then
  DEST="TCP6:[${bare}]:${TARGET_PORT}"
else
  DEST="TCP4:${bare}:${TARGET_PORT}"
fi

exec /usr/bin/socat -d -d "TCP${FAM}-LISTEN:${PORT},fork,reuseaddr" "$DEST"
