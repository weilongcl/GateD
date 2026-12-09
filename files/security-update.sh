#!/usr/bin/env bash
# security-update.sh — apply Debian security-repo updates only.
#
# Simulates an upgrade and installs just the packages whose candidate comes
# from the Debian-Security pocket — everything else keeps its pinned
# bookworm version, so apache/socat/iptables never jump release branches.
# Backported fixes only (2.4.71+deb12uN), not feature upgrades.
#
# Certbot is intentionally untouched — it lives in /opt/certbot-venv and is
# pinned in the Dockerfile. Finishes with apachectl graceful so Apache/PHP
# pick up patched libraries. Safe under cron: flock-guarded, keeps local
# conffile edits, logs to /config/logs/security.log.
set -uo pipefail

exec 9>/run/security-update.lock
flock -n 9 || { echo "security-update already running" >&2; exit 0; }

LOG=/config/logs/security.log
mkdir -p "$(dirname "$LOG")"
exec > >(while IFS= read -r l; do printf '%s | %s\n' "$(date '+%F %T')" "$l"; done >> "$LOG") 2>&1

export DEBIAN_FRONTEND=noninteractive

echo "== security update =="
apt-get update -qq || { echo "apt-get update failed"; exit 1; }

# Packages whose upgrade candidate is a security pocket build.
PKGS="$(apt-get -s upgrade 2>/dev/null | grep '^Inst' | grep -i 'security' | cut -d' ' -f2 || true)"
if [[ -z "$PKGS" ]]; then
  echo "no security updates pending"
else
  echo "applying: $(echo "$PKGS" | tr '\n' ' ')"
  # shellcheck disable=SC2086
  apt-get -y -qq \
      -o "Dpkg::Options::=--force-confdef" \
      -o "Dpkg::Options::=--force-confold" \
      --only-upgrade install $PKGS \
    || { echo "security upgrade failed"; exit 1; }
fi

apachectl graceful 2>/dev/null || true
apt-get clean
echo "== done =="
