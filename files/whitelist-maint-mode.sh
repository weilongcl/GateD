#!/usr/bin/env bash
# whitelist-maint-mode.sh — temporarily open the gate listener ports to the world for
# maintenance (e.g. certbot renew), then restore the exact prior ruleset.
#
#   start : snapshot iptables (+ip6tables when IPV6_ENABLED) and insert a
#           world-wide ACCEPT for the HTTP listener port (the only port an
#           ACME HTTP-01 challenge needs)
#   end   : atomically restore the snapshot — anything added in between is
#           discarded, so no other task should modify rules during a window.
#
# start also schedules an `at` auto-end after MAINT_MODE_TIMEOUT_MIN
# (default 15) minutes, so an interrupted job cannot leave the gate open.
#
# Cron usage (renewals ride this; failure of `start` leaves ports closed,
# which fails safe):
#   0 5 */10 * * whitelist-maint-mode.sh start; certbot renew; \
#       whitelist-maint-mode.sh end; update-cdn-whitelist.sh
set -euo pipefail

CONF="/etc/gated.conf"
IPV6_ENABLED="no"
# shellcheck source=/dev/null
[[ -f "$CONF" ]] && source "$CONF"

BACKUP4="/tmp/iptables-whitelist-backup.rules"
BACKUP6="/tmp/ip6tables-whitelist-backup.rules"

usage() {
  echo "Usage: $0 start|end" >&2
  exit 1
}

ACTION="${1:-}"
if [[ "$ACTION" != "start" && "$ACTION" != "end" ]]; then
  usage
fi

if [[ "$ACTION" == "start" ]]; then
  if [[ -f "$BACKUP4" ]]; then
    echo "Error: backup file $BACKUP4 already exists."
    echo "Maintenance mode appears to have been started previously and not ended."
    echo "If you are sure, remove the backup manually and try again:"
    echo "  sudo rm -f $BACKUP4"
    exit 1
  fi

  echo "Starting maintenance mode (opening the HTTP listener to the world)..."
  iptables-save > "$BACKUP4"

  # Only the HTTP listener needs the world during an ACME renewal — the
  # HTTPS vhosts/portal never participate in HTTP-01 and stay filtered.
  iptables -I INPUT 1 -p tcp --dport ${GATE_HTTP_LISTEN:-80} -j ACCEPT

  if [[ "$IPV6_ENABLED" == "yes" ]]; then
    ip6tables-save > "$BACKUP6"
    ip6tables -I INPUT 1 -p tcp --dport ${GATE_HTTP_LISTEN:-80} -j ACCEPT
  fi

  # Failsafe: a hung certbot or a killed cron job must not leave the gate
  # open to the world — schedule an automatic end. If the paired `end` ran
  # first this no-ops (no backup file to restore).
  if command -v at >/dev/null 2>&1; then
    printf '%s\n' "$0 end" | at "now + ${MAINT_MODE_TIMEOUT_MIN:-15} minutes" 2>/dev/null \
      || echo "WARNING: could not schedule the auto-end failsafe (atd unavailable)" >&2
  fi

  echo "Maintenance mode enabled (auto-ends in ${MAINT_MODE_TIMEOUT_MIN:-15} min). Run:"
  echo "  sudo $0 end"
  echo "when you are done (e.g., after certbot renew)."
  exit 0
fi

# ACTION == "end"
if [[ ! -f "$BACKUP4" ]]; then
  echo "Error: no backup file $BACKUP4 found."
  echo "Cannot end maintenance mode because it was not started (or backup was removed)."
  exit 1
fi

echo "Ending maintenance mode (restoring firewall from backup)..."
iptables-restore < "$BACKUP4"
rm -f "$BACKUP4"

if [[ "$IPV6_ENABLED" == "yes" && -f "$BACKUP6" ]]; then
  ip6tables-restore < "$BACKUP6"
  rm -f "$BACKUP6"
fi

echo "Firewall restored. Whitelist-only access re-enabled."
