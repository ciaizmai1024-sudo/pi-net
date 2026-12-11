#!/usr/bin/env bash
# Non-deploying readiness check for the media experiment path. Absence of
# evidence never becomes PASS: every item that has not actually been executed on
# the target hardware stays NOT_RUN.
set -uo pipefail
cd "$(dirname "$0")/.."
export PATH="$HOME/sdk/go/bin:$PATH"
ready=1
run() { local label=$1; shift; printf '\n--- %s ---\n' "$label"; if "$@"; then echo "PASS: $label"; else echo "FAIL: $label"; ready=0; fi; }
notrun() { echo "NOT_RUN: $1"; ready=0; }
pass() { echo "PASS: $1"; }

run 'Go race tests (includes media monitor, guard, attribution, phases, analysis, report)' go test -race ./...
run 'Go vet' go vet ./...
run 'Frontend type-check and build' make frontend
if command -v docker >/dev/null; then
  run 'Ubuntu isolated traffic-observe subset' scripts/test-media-isolated.sh
  run 'Media panel browser acceptance (real pinet-media run + Chromium)' scripts/test-media-web-render.sh
else
  echo 'BLOCKED: isolated tests require Docker'
  ready=0
fi

binaries=()
for pkg in ./cmd/pinet ./cmd/pinet-media ./cmd/pinet-media-mark; do
  binary=$(mktemp "${TMPDIR:-/tmp}/pinet-arm64.XXXXXXXX") || exit 1
  binaries+=("$binary")
  if CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -o "$binary" "$pkg"; then
    pass "ARM64 cross-build $pkg (cross-build is not a hardware test)"
  else
    echo "FAIL: ARM64 cross-build $pkg"
    ready=0
  fi
done
trap 'rm -f -- "${binaries[@]}"' EXIT

if [ -s docs/screenshots/pinet-media-experiment-panel.png ]; then
  pass "media panel browser screenshot present ($(stat -c%s docs/screenshots/pinet-media-experiment-panel.png) bytes)"
else
  echo "NOT_RUN: media panel browser screenshot missing"
  ready=0
fi
if [ -s docs/screenshots/pinet-http-audit-panel.png ]; then
  pass "HTTP audit panel browser screenshot present ($(stat -c%s docs/screenshots/pinet-http-audit-panel.png) bytes)"
else
  echo "NOT_RUN: HTTP audit panel browser screenshot missing"
  ready=0
fi

notrun 'Pi 3B: pinet-media 30-minute run with the one-second monitor and guard under real vehicle traffic'
notrun 'Pi 3B: 1/5/10/20 Mbps matrix for the media process (the earlier matrix measured the HTTP audit process)'
notrun 'Automatic stop verified by fault injection on the target machine (RSS, temperature, queue watermark, CPU hold, per-layer loss)'
notrun 'DNS/SNI/HTTP attribution observed against the real gateway inventory rather than the stand-in services'
notrun 'Vehicle experiment itself, its report and the media-cache conclusion'
notrun 'Web user authentication (loopback restriction is not authentication)'
notrun 'Production HTTP capture deployment on the gateway'
if (( ready )); then echo 'PASS: READY_FOR_VEHICLE_TEST'; exit 0; fi
echo 'NOT_READY: 车辆实验所需的安全与验证项尚未全部完成（见上方 NOT_RUN）'
exit 1
