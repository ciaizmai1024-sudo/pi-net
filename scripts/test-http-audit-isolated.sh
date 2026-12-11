#!/usr/bin/env bash
# Ephemeral Docker container with its own mount and network namespace plus a
# veth pair. Never touches the host network or production paths.
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="$HOME/sdk/go/bin:$PATH"
dir=$(mktemp -d "${TMPDIR:-/tmp}/pinet-http-audit.XXXXXXXX")
trap 'rm -rf -- "$dir"' EXIT
if [ -n "${PINET_BIN:-}" ]; then cp "$PINET_BIN" "$dir/pinet"; else CGO_ENABLED=0 go build -trimpath -o "$dir/pinet" ./cmd/pinet; fi
docker run --rm --privileged --network bridge \
  -e PINET=/tmp/pinet \
  -v "$dir/pinet:/tmp/pinet:ro" \
  -v "$PWD/tests/integration:/tests:ro" \
  alpine:latest sh -ec 'apk add --no-cache iproute2 python3 util-linux >/dev/null; unshare -m -n sh /tests/http-audit-e2e.sh'
