#!/usr/bin/env bash
# save-tarball.sh — rebuild docker/gated-latest.tar.gz, the deployable image
# consumed by Portainer/offline hosts (INSTALL.md: docker load < tarball).
#
# The tarball is always linux/amd64: the deploy targets are x86_64 NAS/VM
# hosts. On Apple Silicon / arm64 build machines this cross-builds under
# QEMU — slower but correct. Do NOT save a native-arch build: an arm64
# image fails on amd64 hosts with "exec /entrypoint.sh: exec format error".
#
# For a registry push instead of a tarball, use publish.sh — it already
# builds a multi-arch amd64+arm64 manifest.
set -euo pipefail
cd "$(dirname "$0")/.."

docker buildx build --platform linux/amd64 \
  -t ghcr.io/weilongcl/gated:latest -t docker-gate:latest \
  --load -f docker/Dockerfile .
docker save ghcr.io/weilongcl/gated:latest docker-gate:latest \
  | gzip -9 > docker/gated-latest.tar.gz
echo "docker/gated-latest.tar.gz written (linux/amd64)"
