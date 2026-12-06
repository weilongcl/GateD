#!/usr/bin/env bash
# update-cdn-whitelist.sh — refresh INPUT rules that allow the CDN edge
# IPs (per CDN_PROVIDER in the conf) to reach the gate listener ports. Rules are
# tagged CDN-HTTP-HTTPS (legacy tag CF-HTTP-HTTPS is cleaned up too) so this
# script owns them entirely: it deletes its own rules and re-adds from the live
# published ranges. Safe to run any time.
#
# Also writes $CONFIG_DIR/cdn-ranges.txt and regenerates the Apache
# mod_remoteip include so the real client IP flows through to downstream
# vhosts and the access logs.
#
# IPv4 always runs; IPv6 only when IPV6_ENABLED=yes in /etc/gated.conf.
#
# Modes:
#   (no args)      apply rules + write ranges/remoteip files
#   --ranges-v4    print resolved IPv4 ranges and exit (no firewall changes)
#   --ranges-v6    print resolved IPv6 ranges and exit
# Test hook: CDN_FIXTURE_FILE feeds a raw provider response in place of curl.
set -euo pipefail

CONF="/etc/gated.conf"
IPV6_ENABLED="no"
CDN_PROVIDER="cloudflare"
CONFIG_DIR="/config"
# shellcheck source=/dev/null
[[ -f "$CONF" ]] && source "$CONF"
CDN_PROVIDER="${CDN_PROVIDER:-cloudflare}"

die() { echo "ERROR: $*" >&2; exit 1; }

case "$CDN_PROVIDER" in
  cloudflare|cloudfront|gcore) ;;
  *) die "unsupported CDN_PROVIDER: $CDN_PROVIDER (expected cloudflare|cloudfront|gcore)" ;;
esac

IPT4="/usr/sbin/iptables"
IPT6="/usr/sbin/ip6tables"

CF_IPV4_URL="https://www.cloudflare.com/ips-v4"
CF_IPV6_URL="https://www.cloudflare.com/ips-v6"
AWS_URL="https://ip-ranges.amazonaws.com/ip-ranges.json"
GCORE_URL="https://api.gcore.com/cdn/public/net-list"

TAG="CDN-HTTP-HTTPS"

# Which header carries the real client IP at the Apache level. Cloudflare
# overwrites CF-Connecting-IP at the edge; CloudFront and Gcore deliver the
# client as the last entry of X-Forwarded-For.
cdn_real_ip_header() {
  case "$CDN_PROVIDER" in
    cloudflare)         echo "CF-Connecting-IP" ;;
    cloudfront|gcore)   echo "X-Forwarded-For" ;;
  esac
}

fetch_raw() {
  if [[ -n "${CDN_FIXTURE_FILE:-}" ]]; then
    cat "$CDN_FIXTURE_FILE"
  else
    curl -fsSL "$1"
  fi
}

ranges_v4() {
  case "$CDN_PROVIDER" in
    cloudflare)
      fetch_raw "$CF_IPV4_URL" ;;
    cloudfront)
      fetch_raw "$AWS_URL" | python3 -c 'import json,sys
d=json.load(sys.stdin)
print("\n".join(p["ip_prefix"] for p in d["prefixes"] if p.get("service")=="CLOUDFRONT"))' ;;
    gcore)
      fetch_raw "$GCORE_URL" | python3 -c 'import json,sys
d=json.load(sys.stdin)
a=d["addresses"] if isinstance(d,dict) else d
print("\n".join(x.strip() for x in a if ":" not in x))' ;;
  esac
}

ranges_v6() {
  case "$CDN_PROVIDER" in
    cloudflare)
      fetch_raw "$CF_IPV6_URL" ;;
    cloudfront)
      fetch_raw "$AWS_URL" | python3 -c 'import json,sys
d=json.load(sys.stdin)
print("\n".join(p["ipv6_prefix"] for p in d["ipv6_prefixes"] if p.get("service")=="CLOUDFRONT"))' ;;
    gcore)
      fetch_raw "$GCORE_URL" | python3 -c 'import json,sys
d=json.load(sys.stdin)
a=d["addresses"] if isinstance(d,dict) else d
print("\n".join(x.strip() for x in a if ":" in x))' ;;
  esac
}

case "${1:-}" in
  --ranges-v4) ranges_v4; exit 0 ;;
  --ranges-v6) ranges_v6; exit 0 ;;
esac

# Portal not exposed to the internet (PORTAL_WAN != yes) → nothing may allow
# the CDN edge through; sweep any tagged rules that might linger and exit.
if [[ "${PORTAL_WAN:-no}" != "yes" ]]; then
  for cmd in "$IPT4" "$IPT6"; do
    "${cmd}-save" 2>/dev/null | \
      awk -v cmt="(CDN|CF)-HTTP-HTTPS" '$0 ~ cmt { sub(/^-A/, cmd " -D"); print }' cmd="$cmd" | \
      bash || true
  done
  echo "PORTAL_WAN not enabled — CDN edge rules not applied (removed if present)."
  exit 0
fi

echo "Updating $CDN_PROVIDER HTTP/HTTPS whitelist rules..."

# Fetch first, swap second: a failed pull leaves the existing rules
# untouched (fail-closed on the old list) rather than leaving none.
RANGES_TMP=$(mktemp)
ranges_v4 > "$RANGES_TMP"
RANGES6_TMP=""
if [[ "$IPV6_ENABLED" == "yes" ]]; then
  RANGES6_TMP=$(mktemp)
  ranges_v6 > "$RANGES6_TMP"
fi

# Every fetched line must be a real, globally-routable network. A malformed
# or hostile response must never reach iptables — and cdn-ranges.txt is the
# mod_remoteip TRUSTED-PROXY list: a /0, private, or junk entry in it turns
# the real-IP header into an anyone-can-spoof remote address. Any bad line
# aborts the whole update, leaving the previous rules in place.
while read -r net; do
  [[ -z "${net//[[:space:]]/}" ]] && continue
  python3 - "$net" <<'PY' >/dev/null 2>&1 || die "refusing non-public/invalid network in CDN ranges: $net"
import ipaddress, sys
try:
    n = ipaddress.ip_network(sys.argv[1].strip(), strict=False)
except ValueError:
    sys.exit(1)
sys.exit(0 if n.prefixlen > 0 and n.is_global else 1)
PY
done < "$RANGES_TMP"
# Normalize: only stripped, validated lines may reach iptables / the trust file.
grep -oE '[^[:space:]]+' "$RANGES_TMP" > "$RANGES_TMP.clean" && mv "$RANGES_TMP.clean" "$RANGES_TMP"
if [[ "$IPV6_ENABLED" == "yes" ]]; then
  while read -r net; do
    [[ -z "${net//[[:space:]]/}" ]] && continue
    python3 - "$net" <<'PY' >/dev/null 2>&1 || die "refusing non-public/invalid network in CDN ranges: $net"
import ipaddress, sys
try:
    n = ipaddress.ip_network(sys.argv[1].strip(), strict=False)
except ValueError:
    sys.exit(1)
sys.exit(0 if n.prefixlen > 0 and n.is_global else 1)
PY
  done < "$RANGES6_TMP"
  grep -oE '[^[:space:]]+' "$RANGES6_TMP" > "$RANGES6_TMP.clean" && mv "$RANGES6_TMP.clean" "$RANGES6_TMP"
fi
[[ -s "$RANGES_TMP" ]] || die "CDN range fetch produced no usable $CDN_PROVIDER IPv4 ranges"

# Remove our tagged rules (both the current and the legacy CF tag)
cleanup_rules() {
  local cmd="$1"
  "${cmd}-save" | \
    awk -v cmt="(CDN|CF)-HTTP-HTTPS" '$0 ~ cmt { sub(/^-A/, cmd " -D"); print }' cmd="$cmd" | \
    bash || true
}

cleanup_rules "$IPT4"
if [[ "$IPV6_ENABLED" == "yes" ]]; then
  cleanup_rules "$IPT6"
fi

while read -r net; do
  [[ -z "$net" ]] && continue
  $IPT4 -A INPUT -p tcp -s "$net" -m multiport --dports ${GATE_HTTP_LISTEN:-80},${GATE_HTTPS_LISTEN:-443} \
        -m comment --comment "$TAG" -j ACCEPT
done < "$RANGES_TMP"

# Persist the edge list for mod_remoteip (trusted proxy list) — v6 appended
# only when lockdown is on, matching the firewall surface.
mkdir -p "$CONFIG_DIR"
cp "$RANGES_TMP" "$CONFIG_DIR/cdn-ranges.txt"
rm -f "$RANGES_TMP"
echo "IPv4 $CDN_PROVIDER ranges applied."

if [[ "$IPV6_ENABLED" == "yes" ]]; then
  cat "$RANGES6_TMP" >> "$CONFIG_DIR/cdn-ranges.txt"
  while read -r net; do
    [[ -z "$net" ]] && continue
    $IPT6 -A INPUT -p tcp -s "$net" -m multiport --dports ${GATE_HTTP_LISTEN:-80},${GATE_HTTPS_LISTEN:-443} \
          -m comment --comment "$TAG" -j ACCEPT
  done < "$RANGES6_TMP"
  rm -f "$RANGES6_TMP"
  echo "IPv6 $CDN_PROVIDER ranges applied."
fi

# Apache mod_remoteip include — resolved client IP drives X-Forwarded-For
# downstream, the access logs, and PHP REMOTE_ADDR for trusted-proxy paths.
cat > "$CONFIG_DIR/cdn-remoteip.conf" <<EOF
<IfModule mod_remoteip.c>
    RemoteIPHeader $(cdn_real_ip_header)
    RemoteIPTrustedProxyList $CONFIG_DIR/cdn-ranges.txt
</IfModule>
EOF
# graceful only when Apache is already running — during boot it isn't, and
# starting it here would make the entrypoint's foreground exec exit.
if command -v apachectl >/dev/null 2>&1 && pidof apache2 >/dev/null 2>&1; then
  apachectl graceful || true
fi

echo "$CDN_PROVIDER whitelist updated."
