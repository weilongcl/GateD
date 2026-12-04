#!/usr/bin/env bash
# ddns-update.sh — detect the host's public IPv4 and push it to every
# configured DDNS entry. An entry whose last pushed IP matches the detected
# one is skipped (pass --force to update anyway). A failing entry is logged
# and counted but never aborts the others.
#
# Entries live in /config/ddns-entries.tsv (one per line, tab-separated —
# managed by the admin UI via gate-admin ddns-add/ddns-del):
#   provider \t hostname[,hostname…] \t zone \t user \t pass \t token \t url
# provider: cloudflare|dyndns|duckdns|desec|custom
# url placeholders for dyndns/custom: {IP} {HOSTNAME} {USER} {PASS} {TOKEN}
#
# If the entries file is absent or empty, the legacy single-provider conf
# keys are used instead: DDNS_PROVIDER DDNS_HOSTNAME DDNS_ZONE DDNS_USER
# DDNS_PASS DDNS_TOKEN DDNS_URL (+ DDNS_ENABLED=yes master switch).
#
# Flags: --entry N  update only entry N (1-based, non-blank lines)
#        --force    push even when the detected IP is unchanged
#
# Logs to /config/logs/ddns.log — rotated by the gated logrotate config.
# Format: time | provider | hostname | detected IP | result
set -euo pipefail

CONF="/etc/gated.conf"
DDNS_ENABLED="no"; DDNS_PROVIDER="dyndns"; DDNS_HOSTNAME=""
DDNS_ZONE=""; DDNS_USER=""; DDNS_PASS=""; DDNS_TOKEN=""; DDNS_URL=""
CONFIG_DIR="${CONFIG_DIR:-/config}"
# shellcheck source=/dev/null
[[ -f "$CONF" ]] && source "$CONF"

ENTRIES="${DDNS_ENTRIES_FILE:-$CONFIG_DIR/ddns-entries.tsv}"
LOG="$CONFIG_DIR/logs/ddns.log"
STATE_DIR="$CONFIG_DIR/state"

die() { echo "ERROR: $*" >&2; exit 1; }
logline() { # provider hostname ip result
  mkdir -p "$(dirname "$LOG")"
  printf '%s | %s | %s | %s | %s\n' \
    "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" "$1" "$2" "$3" "$4" >> "$LOG"
}

FORCE=0; ONLY=""; MANUAL=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --force)     FORCE=1 ;;
    --manual)    MANUAL=1 ;;   # run even when DDNS_ENABLED=no — Run-now path
    --entry)     shift; ONLY="${1:-}" ;;
    --entry=*)   ONLY="${1#--entry=}" ;;
    *)           [[ "$1" =~ ^[0-9]+$ && -z "$ONLY" ]] && ONLY="$1" ;;
  esac
  shift
done
[[ -z "$ONLY" || "$ONLY" =~ ^[0-9]+$ ]] || die "--entry takes a 1-based entry number"

# The master switch gates the scheduled pass; manual Run-now always runs.
if [[ "$DDNS_ENABLED" != "yes" && "$MANUAL" -eq 0 ]]; then
  echo "DDNS is disabled (DDNS_ENABLED=no)."; exit 0
fi
[[ "$MANUAL" -eq 0 || "$DDNS_ENABLED" == "yes" ]] \
  || echo "note: manual run — the master switch is still off for the schedule"

# ---- entry list: file first, legacy conf as fallback ----------------------
ENTRS=()
if [[ -s "$ENTRIES" ]]; then
  while IFS= read -r line; do
    [[ -n "$line" && "$line" != \#* ]] && ENTRS+=("$line")
  done < "$ENTRIES"
elif [[ -n "$DDNS_HOSTNAME" ]]; then
  ENTRS+=("$DDNS_PROVIDER"$'\t'"$DDNS_HOSTNAME"$'\t'"$DDNS_ZONE"$'\t'"$DDNS_USER"$'\t'"$DDNS_PASS"$'\t'"$DDNS_TOKEN"$'\t'"$DDNS_URL")
fi
[[ ${#ENTRS[@]} -gt 0 ]] || die "no DDNS entries configured (add one on the Dynamic DNS page)"

# ---- detect public IPv4 ---------------------------------------------------
IP=""
if [[ -n "${DDNS_FIXTURE_IP:-}" ]]; then
  IP="$DDNS_FIXTURE_IP"
else
  for u in https://api.ipify.org https://ifconfig.me/ip https://icanhazip.com; do
    IP=$(curl -fsSL --max-time 10 "$u" 2>/dev/null | tr -d '[:space:]' || true)
    [[ -n "$IP" ]] && break
  done
fi
[[ "$IP" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] \
  || { logline "-" "-" "-" "failed (no public IPv4 detected)"; die "could not detect public IPv4"; }

# ---- provider update (one hostname at a time) ------------------------------
subst() { # template ip host user pass token
  local t="$1"
  t="${t//\{IP\}/$2}"; t="${t//\{HOSTNAME\}/$3}"
  t="${t//\{USER\}/$4}"; t="${t//\{PASS\}/$5}"; t="${t//\{TOKEN\}/$6}"
  printf '%s' "$t"
}

update_one() { # prov host zone user pass token url -> prints "ok:detail"|"fail:detail"
  local prov="$1" host="$2" zone="$3" user="$4" pass="$5" token="$6" url="$7"
  local resp="" short bad=0
  case "$prov" in
    cloudflare)
      [[ -n "$token" && -n "$zone" ]] \
        || { echo "fail:cloudflare needs token + zone"; return 0; }
      local zone_id rec
      zone_id=$(curl -fsSL --max-time 15 \
          -H "Authorization: Bearer $token" \
          "https://api.cloudflare.com/client/v4/zones?name=$zone" \
        | python3 -c 'import json,sys
d=json.load(sys.stdin)
r=d.get("result") or []
print(r[0]["id"] if r else "")' || true)
      [[ -n "$zone_id" ]] || { echo "fail:zone '$zone' not found for this token"; return 0; }
      rec=$(curl -fsSL --max-time 15 \
          -H "Authorization: Bearer $token" \
          "https://api.cloudflare.com/client/v4/zones/$zone_id/dns_records?type=A&name=$host" \
        | python3 -c 'import json,sys
d=json.load(sys.stdin)
r=d.get("result") or []
print(r[0]["id"] if r else "")' || true)
      if [[ -n "$rec" ]]; then
        resp=$(curl -fsSL --max-time 15 -X PATCH \
          -H "Authorization: Bearer $token" -H 'Content-Type: application/json' \
          "https://api.cloudflare.com/client/v4/zones/$zone_id/dns_records/$rec" \
          -d "{\"type\":\"A\",\"name\":\"$host\",\"content\":\"$IP\"}") \
          && resp="updated" || resp="update-failed"
      else
        resp=$(curl -fsSL --max-time 15 -X POST \
          -H "Authorization: Bearer $token" -H 'Content-Type: application/json' \
          "https://api.cloudflare.com/client/v4/zones/$zone_id/dns_records" \
          -d "{\"type\":\"A\",\"name\":\"$host\",\"content\":\"$IP\",\"ttl\":120}") \
          && resp="created" || resp="create-failed"
      fi
      ;;
    duckdns)
      [[ -n "$token" ]] || { echo "fail:duckdns needs token"; return 0; }
      resp=$(curl -fsSL --max-time 15 \
        "https://www.duckdns.org/update?domains=$host&token=$token&ip=$IP" || true)
      ;;
    desec)
      [[ -n "$token" ]] || { echo "fail:desec needs token"; return 0; }
      resp=$(curl -fsSL --max-time 15 \
        -u "$host:$token" \
        "https://update.dedyn.io/?hostname=$host&myipv4=$IP" || true)
      ;;
    dyndns)
      [[ -n "$url" ]] || { echo "fail:dyndns needs update URL"; return 0; }
      local base sep
      base="$(subst "$url" "$IP" "$host" "$user" "$pass" "$token")"
      sep='?'; [[ "$base" == *\?* ]] && sep='&'
      resp=$(curl -fsSL --max-time 15 -u "$user:$pass" \
        "${base}${sep}hostname=$host&myip=$IP" || true)
      ;;
    custom)
      [[ -n "$url" ]] || { echo "fail:custom needs a URL template"; return 0; }
      local u
      u="$(subst "$url" "$IP" "$host" "$user" "$pass" "$token")"
      if [[ -n "$user" ]]; then
        resp=$(curl -fsSL --max-time 15 -u "$user:$pass" "$u" || true)
      else
        resp=$(curl -fsSL --max-time 15 "$u" || true)
      fi
      ;;
    *) echo "fail:unsupported provider: $prov"; return 0 ;;
  esac

  short="$(printf '%s' "$resp" | tr '\n' ' ' | cut -c1-80)"
  # dyndns-family APIs answer 200 with failure keywords in the body, and
  # duckdns answers "KO" — treat those as failures too.
  case "$short" in
    *badauth*|*nohost*|*notfqdn*|*abuse*|*badagent*|*badsys*|*911*|*KO*|*-failed) bad=1 ;;
  esac
  if [[ -n "$resp" && $bad -eq 0 ]]; then
    echo "ok:${short:-no-body}"
  else
    echo "fail:${short:-no response}"
  fi
}

# ---- run the pass -----------------------------------------------------------
fail=0; ran=0
i=0
for line in "${ENTRS[@]}"; do
  i=$((i+1))
  [[ -n "$ONLY" && "$i" != "$ONLY" ]] && continue
  ran=1
  # IFS=tab would collapse empty fields — translate to a non-whitespace
  # separator before read so blank columns keep their positions.
  IFS='|' read -r prov hosts zone user pass token url <<< "${line//$'\t'/|}"
  # per-entry skip state keyed by content hash — stable across add/remove
  key="$(printf '%s' "$line" | md5sum | cut -d' ' -f1)"
  lastf="$STATE_DIR/ddns-last-$key"
  LAST="$(cat "$lastf" 2>/dev/null || true)"
  if [[ "$IP" == "$LAST" && $FORCE -eq 0 ]]; then
    echo "entry $i ($prov ${hosts%%,*}) unchanged ($IP) — skipped"
    continue
  fi
  entry_ok=1
  IFS=',' read -ra hs <<< "$hosts"
  for host in "${hs[@]}"; do
    host="${host//[[:space:]]/}"
    [[ -z "$host" ]] && continue
    res="$(update_one "$prov" "$host" "$zone" "$user" "$pass" "$token" "$url")"
    if [[ "$res" == ok:* ]]; then
      logline "$prov" "$host" "$IP" "ok (${res#ok:})"
      echo "entry $i: $prov $host -> $IP (${res#ok:})"
    else
      logline "$prov" "$host" "$IP" "failed (${res#fail:})"
      echo "entry $i: $prov $host FAILED (${res#fail:})" >&2
      entry_ok=0
    fi
  done
  if [[ $entry_ok -eq 1 ]]; then
    mkdir -p "$STATE_DIR"
    printf '%s' "$IP" > "$lastf"
  else
    fail=1
  fi
done
[[ "$ran" -eq 1 ]] || die "no entry number $ONLY (have ${#ENTRS[@]})"

if [[ $fail -eq 0 ]]; then
  echo "DDNS pass complete ($IP)"
else
  echo "DDNS pass finished with failures ($IP)" >&2
  exit 1
fi
