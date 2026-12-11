#!/usr/bin/env bash
# Renders the embedded web UI in headless Chromium against a real captured
# HTTP audit database, inside an ephemeral Docker container with its own mount
# and network namespace. Screenshots are written to docs/screenshots/<name>/.
#
# Override the output directory with OUT_DIR=... for a different set.
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="$HOME/sdk/go/bin:$PATH"
out=${OUT_DIR:-docs/screenshots}
dir=$(mktemp -d "${TMPDIR:-/tmp}/pinet-web-render.XXXXXXXX")
trap 'rm -rf -- "$dir"' EXIT
if [ -n "${PINET_BIN:-}" ]; then cp "$PINET_BIN" "$dir/pinet"; else CGO_ENABLED=0 go build -trimpath -o "$dir/pinet" ./cmd/pinet; fi
mkdir -p "$out"
docker run --rm --privileged --network bridge \
  -e PINET=/pinet-bin/pinet -e SRC=/src -e OUT=/out \
  -v "$dir/pinet:/pinet-bin/pinet:ro" \
  -v "$PWD/tests/integration:/src:ro" \
  -v "$PWD/docs/screenshots:/out" \
  alpine:latest sh -ec '
    apk add --no-cache iproute2 python3 chromium font-noto-cjk font-noto-emoji >/dev/null
    unshare -m --propagation private sh -c "
      mount -t tmpfs tmpfs /tmp
      mkdir -p /work && mount -o bind /out /work
      chromium --headless=new --no-sandbox --version
      cp /src/web-render.sh /src/http-audit-app.py /tmp/
      exec sh /tmp/web-render.sh
    "'
echo "screenshots in $out"
