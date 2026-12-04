#!/usr/bin/env bash
# publish.sh — build a multi-arch GateD image and push it to a registry
# (ghcr.io by default). RUN THIS LOCALLY — it uses your docker daemon and
# your registry credentials. GitHub does NOT run scripts that merely exist
# in the repo; automating this would need a GitHub Actions workflow.
#
# One-time setup:
#   GH_USER=<your-gh-username>
#   echo "$GH_PAT" | docker login ghcr.io -u "$GH_USER" --password-stdin
#   (GH_PAT = GitHub personal access token with write:packages scope)
#
# Usage:
#   ./publish.sh                 # pushes REPO:latest (multi-arch manifest)
#   ./publish.sh v1.2.0          # pushes REPO:v1.2.0
#   ./publish.sh v1.2.0 latest   # pushes both tags in one manifest build
#   REPO=ghcr.io/you/gated ./publish.sh v1.2.0
set -euo pipefail

cd "$(dirname "$0")/.."
REPO="${REPO:-ghcr.io/weilongcl/gated}"
TAGS=("$@")
[[ ${#TAGS[@]} -eq 0 ]] && TAGS=(latest)

ARGS=()
for t in "${TAGS[@]}"; do ARGS+=(-t "$REPO:$t"); done

# One buildx invocation builds both architectures and pushes a single
# manifest list — clients pull the right arch automatically.
docker buildx build --platform linux/amd64,linux/arm64 \
  "${ARGS[@]}" -f docker/Dockerfile --push .

for t in "${TAGS[@]}"; do echo "pushed $REPO:$t"; done
