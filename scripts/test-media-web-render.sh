#!/usr/bin/env bash
# Renders the media experiment panel in headless Chromium against a real
# pinet-media run inside an ephemeral Docker container with its own mount and
# network namespace. Screenshots and the generated report land in
# docs/screenshots (override with OUT_DIR).
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="$HOME/sdk/go/bin:$PATH"
out=${OUT_DIR:-docs/screenshots}
dir=$(mktemp -d "${TMPDIR:-/tmp}/pinet-media-render.XXXXXXXX")
trap 'rm -rf -- "$dir"' EXIT
if [ -n "${PINET_MEDIA_BIN:-}" ]; then
  cp "$PINET_MEDIA_BIN" "$dir/pinet-media"
  cp "${PINET_MEDIA_MARK_BIN:?set PINET_MEDIA_MARK_BIN with PINET_MEDIA_BIN}" "$dir/pinet-media-mark"
else
  CGO_ENABLED=0 go build -trimpath -o "$dir/pinet-media" ./cmd/pinet-media
  CGO_ENABLED=0 go build -trimpath -o "$dir/pinet-media-mark" ./cmd/pinet-media-mark
fi
chmod +x "$dir/pinet-media" "$dir/pinet-media-mark"
mkdir -p "$out"
docker run --rm --privileged --network bridge \
  -e MEDIA=/pinet-bin/pinet-media -e MARK=/pinet-bin/pinet-media-mark \
  -e SRC=/src -e OUT=/out \
  -v "$dir:/pinet-bin:ro" \
  -v "$PWD/tests/integration:/src:ro" \
  -v "$PWD/$out:/out" \
  alpine:latest sh -ec '
    apk add --no-cache iproute2 python3 chromium font-noto-cjk font-noto-emoji >/dev/null
    unshare -m --propagation private sh -c "
      mount -t tmpfs tmpfs /tmp
      mkdir -p /work && mount -o bind /out /work
      chromium --headless=new --no-sandbox --version
      cp /src/media-web-render.sh /src/http-audit-app.py /src/media-fake-services.py /tmp/
      sed -i s#/src/#/tmp/#g /tmp/media-web-render.sh
      exec sh /tmp/media-web-render.sh
    "'
echo "screenshots and report in $out"
