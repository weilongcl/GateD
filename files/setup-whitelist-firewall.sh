#!/usr/bin/env bash
# setup-whitelist-firewall.sh — build the gated INPUT policy.
#
# IPv4: loopback + established allowed, static CIDRs allowed, jump into the
# WHITELIST chain (per-source ACCEPTs managed by ip-whitelist.sh), SSH from
# LAN only, CDN edge ranges allowed to the gate ports, then INPUT DROP.
#
# IPv6 (IPV6_ENABLED=yes): same shape plus ICMPv6 and DHCPv6-client accepts —
# REQUIRED before the DROP policy or neighbor discovery breaks and the host
# loses v6 connectivity entirely.
#
# Safe to re-run: every rule is checked with -C before insertion.
# Run at boot via: @reboot /usr/local/sbin/setup-whitelist-firewall.sh
set -euo pipefail

CONF="/etc/gated.conf"
STATE_DIR="/var/lib/gated"
PERM_FILE="${STATE_DIR}/permanent.list"
TIMED_FILE="${STATE_DIR}/timed.list"
CDN_UPDATE="/usr/local/sbin/update-cdn-whitelist.sh"

LAN_CIDR="192.168.0.0/16"
EXTRA_CIDRS=""
IPV6_ENABLED="no"
LAN6_CIDRS="fe80::/10"
EXTRA6_CIDRS=""
# shellcheck source=/dev/null
[[ -f "$CONF" ]] && source "$CONF"

# The static CIDR lists accept commas too — normalize to spaces once.
LAN_CIDR="${LAN_CIDR//,/ }";   EXTRA_CIDRS="${EXTRA_CIDRS//,/ }"
LAN6_CIDRS="${LAN6_CIDRS//,/ }"; EXTRA6_CIDRS="${EXTRA6_CIDRS//,/ }"

IPT="/usr/sbin/iptables"
IPT6="/usr/sbin/ip6tables"

ensure() { # ensure <iptables-bin> <table-args...>: -C then -I
  local bin="$1"; shift
  "$bin" -C "$@" 2>/dev/null || "$bin" -I "$@"
}

# The rebuild path is additive-only, so CIDRs removed from the conf would
# keep their ACCEPTs forever without a prune. The static loops own three
# exact rule shapes: bare "-s CIDR -j ACCEPT" in INPUT and WHITELIST, and
# the SSH "-s CIDR ... --dport 22" rule — delete any not in the live set.
prune_static_cidrs() { # <iptables-bin> <live cidrs...>
  local bin="$1"; shift
  local live=" $* " c
  "$bin" -S INPUT 2>/dev/null | grep -oP '^-A INPUT -s \K\S+(?= -j ACCEPT$)' \
    | while read -r c; do
        [[ "$live" == *" $c "* ]] || "$bin" -D INPUT -s "$c" -j ACCEPT
      done
  "$bin" -S INPUT 2>/dev/null | grep -- '--dport 22' | grep -oP -- '-s \K\S+' \
    | while read -r c; do
        [[ "$live" == *" $c "* ]] || \
          "$bin" -S INPUT | grep -- '--dport 22' | grep -F -- "-s $c " \
            | sed "s#^-A #$bin -D #" | bash
      done
  "$bin" -S WHITELIST 2>/dev/null | grep -oP '^-A WHITELIST -s \K\S+(?= -j ACCEPT$)' \
    | while read -r c; do
        [[ "$live" == *" $c "* ]] || "$bin" -D WHITELIST -s "$c" -j ACCEPT
      done
}

# Replay still-active timed entries with their remaining TTL, prune expired.
# replay_timed <iptables-bin> <family:4|6>
replay_timed() {
  local bin="$1" fam="$2" entry exp tag ts
  [[ -f "$TIMED_FILE" ]] || return 0
  local now; now="$(date +%s)"
  : > "${TIMED_FILE}.new"
  while IFS='|' read -r entry exp; do
    [[ -z "$entry" ]] && continue
    if [[ "$exp" =~ ^[0-9]+$ && "$exp" -gt "$now" ]]; then
      echo "${entry}|${exp}" >> "${TIMED_FILE}.new"
      if { [[ "$fam" == "6" && "$entry" == *:* ]] \
        || [[ "$fam" == "4" && "$entry" != *:* ]]; }; then
        # Tag with the same "whitelist-<ip>-<tag>" shape the UI classifies —
        # and let expiry match the unique comment, NOT the bare source (a
        # source match could also delete port-restricted system rules, e.g.
        # the docker-gateway listener rule, when they share an IP).
        tag="whitelist-${entry}-${exp}"
        ensure "$bin" WHITELIST -s "$entry" -j ACCEPT -m comment --comment "$tag"
        if command -v at >/dev/null 2>&1; then
          # `at` has no "seconds" unit — schedule at the exact epoch with -t.
          ts="$(date -d "@${exp}" +'%Y%m%d%H%M.%S' 2>/dev/null || true)"
          # grep the unique tag, not the source — it may print unquoted, and
          # a bare -s match could delete restricted system rules on the IP.
          [[ -n "$ts" ]] && \
            echo "/usr/local/sbin/wl-expire.sh $bin '$entry' '$tag' $exp" \
              | at -t "$ts" >/dev/null 2>&1 || true
        fi
      fi
    else
      # Expired while we were down — the at job never ran. Prune it here
      # (the .new file simply drops it) and record the timeout so Recent
      # activity still shows it.
      ecidr="$entry"
      case "$ecidr" in */*) ;; *:*) ecidr="${ecidr}/128" ;; *) ecidr="${ecidr}/32" ;; esac
      printf '%s | system | expire | %s | - | success | \n' "$(date -Is)" "$ecidr" \
        >> /config/logs/audit/whitelist-audit.log 2>/dev/null || true
    fi
  done < "$TIMED_FILE"
  mv "${TIMED_FILE}.new" "$TIMED_FILE"
}

# ---------------- IPv4 ----------------
$IPT -nL WHITELIST >/dev/null 2>&1 || $IPT -N WHITELIST

# Loopback + established traffic
ensure "$IPT" INPUT -i lo -j ACCEPT
ensure "$IPT" INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT

# Static CIDRs: unrestricted access (INPUT + WHITELIST)
for cidr in $LAN_CIDR $EXTRA_CIDRS; do
  ensure "$IPT" INPUT -s "$cidr" -j ACCEPT
  ensure "$IPT" WHITELIST -s "$cidr" -j ACCEPT
done

# Per-IP gate: consult WHITELIST early in INPUT
ensure "$IPT" INPUT -j WHITELIST

# SSH: loopback + static CIDRs only (once DROP is set)
for cidr in $LAN_CIDR $EXTRA_CIDRS; do
  ensure "$IPT" INPUT -p tcp --dport 22 -s "$cidr" -j ACCEPT
done

prune_static_cidrs "$IPT" $LAN_CIDR $EXTRA_CIDRS

# Replay permanent whitelist entries (survive reboot)
if [[ -f "$PERM_FILE" ]]; then
  while IFS= read -r entry; do
    [[ -z "$entry" || "$entry" == *:* ]] && continue
    ensure "$IPT" WHITELIST -s "$entry" -j ACCEPT -m comment --comment "permanent-whitelist-${entry}"
  done < "$PERM_FILE"
fi

replay_timed "$IPT" 4

# ---------------- IPv6 ----------------
if [[ "$IPV6_ENABLED" == "yes" ]]; then
  $IPT6 -nL WHITELIST >/dev/null 2>&1 || $IPT6 -N WHITELIST

  # REQUIRED before any DROP policy: ICMPv6 carries NDP/RA/ping. Without
  # this, neighbor discovery fails and the host loses all v6 connectivity.
  ensure "$IPT6" INPUT -p icmpv6 -j ACCEPT
  # DHCPv6 client replies (only relevant on stateful v6 networks; harmless otherwise)
  ensure "$IPT6" INPUT -p udp --dport 546 -j ACCEPT

  ensure "$IPT6" INPUT -i lo -j ACCEPT
  ensure "$IPT6" INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT

  for cidr in $LAN6_CIDRS $EXTRA6_CIDRS; do
    ensure "$IPT6" INPUT -s "$cidr" -j ACCEPT
    ensure "$IPT6" WHITELIST -s "$cidr" -j ACCEPT
  done

  ensure "$IPT6" INPUT -j WHITELIST

  for cidr in $LAN6_CIDRS $EXTRA6_CIDRS; do
    ensure "$IPT6" INPUT -p tcp --dport 22 -s "$cidr" -j ACCEPT
  done

  prune_static_cidrs "$IPT6" $LAN6_CIDRS $EXTRA6_CIDRS

  if [[ -f "$PERM_FILE" ]]; then
    while IFS= read -r entry; do
      [[ -z "$entry" || "$entry" != *:* ]] && continue
      ensure "$IPT6" WHITELIST -s "$entry" -j ACCEPT -m comment --comment "permanent-whitelist-${entry}"
    done < "$PERM_FILE"
  fi

  replay_timed "$IPT6" 6
fi

# ---------------- Cloudflare ranges ----------------
# CDN rules live in update-cdn-whitelist.sh, tagged CDN-HTTP-HTTPS, so
# the refresh cron owns them entirely (no duplicate untagged copies here).
if [[ -x "$CDN_UPDATE" ]]; then
  "$CDN_UPDATE" || echo "WARNING: CDN range update failed; the gate ports may be unreachable from the edge." >&2
fi

# ---------------- Default policy ----------------
$IPT -P INPUT DROP
if [[ "$IPV6_ENABLED" == "yes" ]]; then
  $IPT6 -P INPUT DROP
fi

echo "Firewall whitelist setup complete."
$IPT -L INPUT -n -v
$IPT -L WHITELIST -n -v
if [[ "$IPV6_ENABLED" == "yes" ]]; then
  $IPT6 -L INPUT -n -v
  $IPT6 -L WHITELIST -n -v
fi
