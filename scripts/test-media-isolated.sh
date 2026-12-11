#!/usr/bin/env bash
# Runs only in an ephemeral Docker container; no host network or production
# filesystem mounts. Requires Docker, Go and the ability to download packages.
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="$HOME/sdk/go/bin:$PATH"
dir=$(mktemp -d "${TMPDIR:-/tmp}/pinet-media-isolated.XXXXXXXX")
trap 'rm -rf -- "$dir"' EXIT
CGO_ENABLED=0 go build -o "$dir/observer" ./cmd/pinet-traffic-observe
docker run --rm --privileged --network bridge \
  -v "$dir/observer:/tmp/pinet-traffic-observe:ro" \
  -v "$PWD/tests/integration/media-phase-http.sh:/tests/phase-http.sh:ro" \
  -v "$PWD/tests/integration/media-phase-long.sh:/tests/phase-long.sh:ro" \
  -v "$PWD/tests/integration/media-ipv6.sh:/tests/ipv6.sh:ro" \
  alpine:latest sh -ec 'apk add --no-cache iproute2 util-linux busybox-extras python3 >/dev/null; unshare -m -n sh /tests/phase-http.sh; unshare -m -n sh /tests/phase-long.sh; unshare -m -n sh /tests/ipv6.sh'
