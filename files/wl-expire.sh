#!/usr/bin/env bash
# wl-expire.sh — expire one timed whitelist entry (invoked by `at` jobs).
#
#   wl-expire.sh <iptables|ip6tables> <ip> <rule-tag> <timed-epoch>
#
# Removes every WHITELIST rule carrying the unique comment tag (never a bare
# -s match — port-pinned system rules can share the source IP), prunes the
# exact "IP|epoch" line from timed.list (a deduped re-add has a newer epoch
# and must survive), flushes conntrack, and appends a whitelist-audit line so
# the UI's Recent activity shows the timeout as: system | expire | success.
set -uo pipefail

BIN="${1:?usage: wl-expire.sh <bin> <ip> <tag> <epoch>}"
IP="${2:?}"
TAG="${3:?}"
EPOCH="${4:-}"

TIMED_FILE="/var/lib/gated/timed.list"
AUDIT_LOG="/config/logs/audit/whitelist-audit.log"
mkdir -p "$(dirname "$AUDIT_LOG")"

"$BIN" -S WHITELIST 2>/dev/null | grep -F -- "$TAG" \
  | sed "s#^-A #$BIN -D #" | bash

[[ -n "$EPOCH" ]] && \
  sed -i "\#^${IP}|${EPOCH}\$#d" "$TIMED_FILE" 2>/dev/null || true

conntrack -D -s "$IP" >/dev/null 2>&1 \
  || conntrack -D -f ipv6 -s "$IP" >/dev/null 2>&1 || true

cidr="$IP"
case "$cidr" in
  */*) ;;
  *:*) cidr="${cidr}/128" ;;
  *)   cidr="${cidr}/32" ;;
esac
printf '%s | system | expire | %s | - | success | \n' \
  "$(date -Is)" "$cidr" >> "$AUDIT_LOG" 2>/dev/null || true
