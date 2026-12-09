#!/usr/bin/env bash
# log-guard.sh — hard byte quota on /config/logs (hourly, via cron).
#
# journald-vacuum semantics: the quota is on TOTAL size, not per-file —
# the same role SystemMaxUse plays on systemd hosts, which can't run
# inside the container (PID1 is apache, not systemd). Enforcement order:
#   1. rotate now any live log already past the per-file bound, so the
#      archive prune works on compressed copies, not live data;
#   2. delete rotated archives oldest-first until under the cap;
#   3. still over with no archives left — a live file alone blows it, so
#      truncate the largest to a tail (same loss model as journald
#      dropping a journal file: newest data survives, oldest dies).
set -euo pipefail

LOGS="${LOGS_DIR:-/config/logs}"
CAP_KB=$((500 * 1024))           # total quota for everything under logs/
MAXSIZE_C=$((50 * 1024 * 1024))  # per-file bound — mirrors logrotate maxsize
LIVE_TAIL=$((32 * 1024 * 1024))  # tail kept when a live file is truncated

total_kb() { du -sk --apparent-size "$LOGS" 2>/dev/null | cut -f1; }

# 1. Early-rotate oversized live files (weekly cron would otherwise wait).
if find "$LOGS" -name '*.log' -size "+${MAXSIZE_C}c" -print -quit 2>/dev/null | grep -q .; then
  /usr/sbin/logrotate /etc/logrotate.d/gated 2>/dev/null || true
fi

# 2. Archive prune — oldest rotated copies die first.
find "$LOGS" -type f -name '*.log.*' -printf '%T@ %p\n' 2>/dev/null | sort -n \
  | while read -r _ f; do
      [[ "$(total_kb)" -le "$CAP_KB" ]] && break
      rm -f "$f"
    done

# 3. Live files alone over the cap — truncate largest-first to the tail.
find "$LOGS" -type f -name '*.log' -printf '%s %p\n' 2>/dev/null | sort -rn \
  | while read -r sz f; do
      [[ "$(total_kb)" -le "$CAP_KB" ]] && break
      [[ "$sz" -le "$LIVE_TAIL" ]] && continue
      tail -c "$LIVE_TAIL" "$f" > "$f.guardtmp" 2>/dev/null \
        && cat "$f.guardtmp" > "$f" && rm -f "$f.guardtmp" || true
    done
