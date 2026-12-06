#!/usr/bin/env bash
# reimage.sh — rebuild the gate image with the latest base + packages and
# recreate the container. All state under ./config is preserved (config,
# whitelist lists, certs, admin creds, vhosts, logs) — a fresh install of
# the software, not of your settings.
#
#   ./reimage.sh            pull newer base, rebuild, recreate
#   ./reimage.sh --no-cache additionally rebuild every layer from scratch
set -euo pipefail
cd "$(dirname "$0")"

NOCACHE=""
[[ "${1:-}" == "--no-cache" ]] && NOCACHE="--no-cache"

echo "==> Rebuilding image (fresh base + packages)…"
docker compose build --pull $NOCACHE

echo "==> Recreating container…"
docker compose up -d --force-recreate

echo "==> Pruning old image layers…"
docker image prune -f

echo "Done. ./config state was preserved. Logs: docker compose logs -f"
