#!/usr/bin/env bash
# Local, non-deploying checks. Hardware and manual checks are never inferred
# from a cross-compile or a past run. Exit nonzero unless every item is PASS.
set -uo pipefail
cd "$(dirname "$0")/.."
export PATH="${HOME}/sdk/go/bin:$PATH"
all_pass=1
check() {
  local name=$1; shift
  printf '\n--- %s ---\n' "$name"
  if "$@"; then printf 'PASS: %s\n' "$name"; else printf 'FAIL: %s\n' "$name"; all_pass=0; fi
}
not_run() { printf 'NOT_RUN: %s\n' "$1"; all_pass=0; }
check 'Go race tests' go test -race ./...
check 'Go vet' go vet ./...
if command -v npm >/dev/null && [[ -d frontend/node_modules ]]; then
  check 'Vue build' npm --prefix frontend run build
else
  printf 'BLOCKED: Vue build (npm or frontend/node_modules unavailable)\n'; all_pass=0
fi
binary=$(mktemp "${TMPDIR:-/tmp}/pinet-arm64-release-check.XXXXXXXX") || exit 1
trap 'rm -f -- "$binary"' EXIT
check 'Linux ARM64 cross-build (not hardware execution)' env CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -o "$binary" ./cmd/pinet
check 'Git whitespace check' git diff --check
not_run 'Ubuntu AF_PACKET to SQLite/API integration'
not_run 'TCP exceptional cases through AF_PACKET to SQLite/API'
not_run 'Pi 3B baseline, concurrency, 30-minute test and recovery'
not_run 'Web authentication and browser screenshot'
not_run 'SQLite capacity protection and fault handling'
not_run 'Isolated deployment rollback fault injection'
if (( all_pass )); then printf '\nPASS: release acceptance\n'; exit 0; fi
printf '\nNOT_RUN: full release acceptance; see checks above\n'; exit 1
