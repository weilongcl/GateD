#!/usr/bin/env bash
# run-tests.sh — host-side test runner (macOS + colima/docker).
#   1. bash -n on every script
#   2. shellcheck (if installed)
#   3. Docker: debian:12 container, real install, assertion suite
set -uo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 1
FAIL=0

echo "=== 1. Syntax check ==="
for f in install.sh files/*.sh tests/*.sh; do
  bash -n "$f" && echo "  OK  $f" || { echo "  FAIL $f"; FAIL=1; }
done

echo "=== 2. shellcheck ==="
if command -v shellcheck >/dev/null; then
  for f in install.sh files/*.sh tests/*.sh; do
    if shellcheck -S warning "$f"; then echo "  OK  $f"; else echo "  ISSUES $f"; fi
  done
else
  echo "  shellcheck not installed — skipping (brew install shellcheck)"
fi

echo "=== 3. Docker install test ==="
if ! docker info >/dev/null 2>&1; then
  echo "  Docker daemon not reachable — start colima/docker first:"
  echo "    colima start && bash tests/run-tests.sh"
  exit "$FAIL"
fi

docker build -q -t cfga-test -f tests/Dockerfile . >/dev/null \
  && echo "  image built" || { echo "  docker build FAILED"; exit 1; }

# NET_ADMIN required for iptables inside the container.
docker run --rm --cap-add NET_ADMIN cfga-test
RC=$?

echo "=== Result ==="
[ "$RC" -eq 0 ] && [ "$FAIL" -eq 0 ] \
  && echo "ALL TESTS PASSED" \
  || echo "FAILURES — see output above"
exit $(( RC != 0 || FAIL != 0 ))
