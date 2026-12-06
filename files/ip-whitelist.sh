#!/usr/bin/env bash
# ip-whitelist.sh — manage per-source-IP ACCEPT rules in the WHITELIST chain.
#
#   add <ip_or_cidr> <duration>   ACCEPT source until `at` expiry removes it
#   remove <ip_or_cidr>           delete matching rules (also drops permanent entry)
#   permanent <ip_or_cidr>        ACCEPT with no expiry; persisted and replayed
#                                 at boot by setup-whitelist-firewall.sh
#
# IPv4 and IPv6 are both supported; the family is detected from the address
# and routed to iptables / ip6tables respectively. IPv6 requires
# IPV6_ENABLED=yes in /etc/gated.conf.
set -euo pipefail

CONF="/etc/gated.conf"
STATE_DIR="/var/lib/gated"
PERM_FILE="${STATE_DIR}/permanent.list"
TIMED_FILE="${STATE_DIR}/timed.list"   # "IP|expiry_epoch" — replayed at boot

LAN_CIDR="192.168.0.0/16"
EXTRA_CIDRS=""
IPV6_ENABLED="no"
LAN6_CIDRS="fe80::/10"
EXTRA6_CIDRS=""
# shellcheck source=/dev/null
[[ -f "$CONF" ]] && source "$CONF"

ACTION="${1:-}"
IP="${2:-}"
DURATION="${3:-}"
CHAIN="WHITELIST"

if [[ "$ACTION" != "add" && "$ACTION" != "remove" && "$ACTION" != "permanent" ]]; then
  echo "Usage: $0 add <ip_or_cidr> <duration> | remove <ip_or_cidr> | permanent <ip_or_cidr>" >&2
  exit 1
fi

if [[ -z "$IP" ]]; then
  echo "IP required" >&2
  exit 1
fi

# Canonicalize (1.2.3.4 -> 1.2.3.4/32, ::1 -> ::1/128) so rule matching in
# "remove" aligns with iptables -S output. Detects family at the same time.
CANONICAL_IP="$(
python3 - "$IP" <<'EOF' 2>/dev/null
import ipaddress, sys
try:
    print(ipaddress.ip_network(sys.argv[1], strict=False))
except ValueError:
    sys.exit(1)
EOF
)" || {
  echo "Invalid IP or CIDR format: $IP" >&2
  exit 1
}
IP="$CANONICAL_IP"

# A /0 would ACCEPT every source — the entire point of the gate is per-IP
# control. Refuse it on adds even though ip_network() considers it valid;
# remove stays allowed so a legacy /0 rule can still be cleaned up.
if [[ "$ACTION" != "remove" && ( "$IP" == "0.0.0.0/0" || "$IP" == "::/0" ) ]]; then
  echo "Refusing /0 — whitelisting every address defeats the gate" >&2
  exit 1
fi

if [[ "$IP" == *:* ]]; then
  if [[ "$IPV6_ENABLED" != "yes" ]]; then
    echo "IPv6 address given but IPV6_ENABLED is not 'yes' in $CONF" >&2
    exit 1
  fi
  IPTABLES_BIN="/usr/sbin/ip6tables"
  STATIC_CIDRS="${LAN6_CIDRS//,/ } ${EXTRA6_CIDRS//,/ }"
else
  IPTABLES_BIN="/usr/sbin/iptables"
  STATIC_CIDRS="${LAN_CIDR//,/ } ${EXTRA_CIDRS//,/ }"
fi

if [[ ! -x "$IPTABLES_BIN" ]]; then
  echo "iptables binary not found at $IPTABLES_BIN" >&2
  exit 1
fi

$IPTABLES_BIN -nL "$CHAIN" >/dev/null 2>&1 || $IPTABLES_BIN -N "$CHAIN"
$IPTABLES_BIN -C INPUT -j "$CHAIN" >/dev/null 2>&1 || $IPTABLES_BIN -I INPUT -j "$CHAIN"

for cidr in $STATIC_CIDRS; do
  if ! $IPTABLES_BIN -C "$CHAIN" -s "$cidr" -j ACCEPT >/dev/null 2>&1; then
    $IPTABLES_BIN -I "$CHAIN" -s "$cidr" -j ACCEPT
  fi
done

# Dedupe on an EXACT source match only — an enclosing range never counts as
# a duplicate. When an identical source already has a rule: a timed
# predecessor is dropped so the latest request wins (its rule, persisted
# expiry and 'at' job replace the old ones); a non-timed predecessor
# (permanent or static CIDR) keeps its rule and the new request is a
# successful no-op.
dedupe_exact() {
  # -C never matches real rules (they carry -m comment extras), so detect
  # existing entries from -S output the same way "remove" does.
  local rules
  rules="$($IPTABLES_BIN -S "$CHAIN" | grep -F -- "-s $IP" | grep -v -- ' -p ' || true)"
  [[ -z "$rules" ]] && return 0
  if grep -q "^${IP}|" "$TIMED_FILE" 2>/dev/null; then
    # Timed predecessor: drop its rules + persisted line so the latest
    # request wins. Its stale 'at' job is harmless — it deletes by the old
    # comment tag and IP|old-epoch line, neither of which will exist.
    echo "Replacing existing timed entry for $IP"
    while IFS= read -r rule; do
      echo "$rule" | sed "s#^-A #$IPTABLES_BIN -D #" | bash
    done <<< "$rules"
    grep -v "^${IP}|" "$TIMED_FILE" > "${TIMED_FILE}.tmp" 2>/dev/null || true
    [[ -f "${TIMED_FILE}.tmp" ]] && mv "${TIMED_FILE}.tmp" "$TIMED_FILE"
    return 0
  fi
  echo "Already whitelisted: $IP — existing non-timed entry kept"
  exit 0
}

if [[ "$ACTION" == "add" ]]; then
  if [[ -z "$DURATION" ]]; then
    echo "Duration required for add" >&2
    exit 1
  fi

  dedupe_exact

  COMMENT="whitelist-${IP}-$(date +%s)"

  if ! $IPTABLES_BIN -C "$CHAIN" -s "$IP" -j ACCEPT >/dev/null 2>&1; then
    $IPTABLES_BIN -I "$CHAIN" -s "$IP" -j ACCEPT -m comment --comment "$COMMENT"
  fi

  if ! command -v at >/dev/null 2>&1; then
    echo "Warning: 'at' command not found; rule will not auto-expire."
    exit 0
  fi

  # Persist the expiry so the rule can be replayed (with remaining TTL)
  # after a reboot — the iptables rule and 'at' job are runtime-only.
  if EXPIRY_EPOCH="$(date -d "now + $DURATION" +%s 2>/dev/null)"; then
    mkdir -p "$STATE_DIR"; touch "$TIMED_FILE"
    grep -v "^${IP}|" "$TIMED_FILE" > "${TIMED_FILE}.tmp" 2>/dev/null || true
    mv "${TIMED_FILE}.tmp" "$TIMED_FILE"
    echo "${IP}|${EXPIRY_EPOCH}" >> "$TIMED_FILE"
  else
    echo "Warning: could not parse '$DURATION' as a time offset; rule will not persist across reboot."
  fi

  # Expire this specific rule by matching its unique comment, and drop
  # the persisted entry at the same time — by its exact IP|epoch line, so a
  # deduped re-add (same IP, newer epoch) is not clobbered by the old job.
  echo "/usr/local/sbin/wl-expire.sh $IPTABLES_BIN '$IP' '$COMMENT' $EXPIRY_EPOCH" \
    | at now + "$DURATION" >/dev/null 2>&1 || {
      echo "Warning: could not schedule expiry via 'at' (is atd running?)."
    }

  echo "Added $IP for $DURATION"
  exit 0
fi

if [[ "$ACTION" == "permanent" ]]; then
  dedupe_exact
  PERM_COMMENT="permanent-whitelist-${IP}"
  if ! $IPTABLES_BIN -C "$CHAIN" -s "$IP" -j ACCEPT >/dev/null 2>&1; then
    $IPTABLES_BIN -I "$CHAIN" -s "$IP" -j ACCEPT -m comment --comment "$PERM_COMMENT"
  fi

  # Persist so setup-whitelist-firewall.sh replays it after reboot.
  mkdir -p "$STATE_DIR"
  touch "$PERM_FILE"
  grep -qxF "$IP" "$PERM_FILE" || echo "$IP" >> "$PERM_FILE"

  echo "Added permanent whitelist for $IP"
  exit 0
fi

# Cut established sessions for a revoked source. INPUT accepts
# ESTABLISHED,RELATED before WHITELIST, so a plain rule delete leaves an
# open TCP session alive until it ends on its own. Flushing the flow
# table drops the packets and the socat/Apache side errors out.
ct_cut() {
  command -v conntrack >/dev/null 2>&1 || return 0
  conntrack -D -s "$1" >/dev/null 2>&1 \
    || conntrack -D -f ipv6 -s "$1" >/dev/null 2>&1 || true
}

if [[ "$ACTION" == "remove" ]]; then
  # Exclude port-restricted system rules (-p tcp --dports...) — they share
  # source IPs with whitelist entries (e.g. the docker gateway listener)
  # and must never be deleted by a user-facing remove.
  RULES="$($IPTABLES_BIN -S "$CHAIN" | grep -F -- "-s $IP" | grep -v -- ' -p ' || true)"

  if [[ -z "$RULES" ]]; then
    echo "No rules found for $IP"
  else
    while IFS= read -r rule; do
      # Convert "-A WHITELIST ..." to "<iptables> -D WHITELIST ..."
      echo "$rule" | sed "s#^-A #$IPTABLES_BIN -D #" | bash
    done <<< "$RULES"
    echo "Removed $IP"
  fi

  # Drop any matching permanent/timed entries so they aren't replayed at boot.
  if [[ -f "$PERM_FILE" ]] && grep -qxF "$IP" "$PERM_FILE"; then
    grep -vxF "$IP" "$PERM_FILE" > "${PERM_FILE}.tmp" || true
    mv "${PERM_FILE}.tmp" "$PERM_FILE"
  fi
  if [[ -f "$TIMED_FILE" ]] && grep -q "^${IP}|" "$TIMED_FILE"; then
    grep -v "^${IP}|" "$TIMED_FILE" > "${TIMED_FILE}.tmp" || true
    mv "${TIMED_FILE}.tmp" "$TIMED_FILE"
  fi

  ct_cut "$IP"

  exit 0
fi
