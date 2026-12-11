#!/usr/bin/env bash
# Non-deploying readiness check: absence of evidence never means PASS.
set -uo pipefail
cd "$(dirname "$0")/.."
export PATH="$HOME/sdk/go/bin:$PATH"
ready=1
run() { local label=$1; shift; printf '\n--- %s ---\n' "$label"; if "$@"; then echo "PASS: $label"; else echo "FAIL: $label"; ready=0; fi; }
notrun() { echo "NOT_RUN: $1"; ready=0; }
run 'Go race tests' go test -race ./...
run 'Go vet' go vet ./...
if command -v docker >/dev/null; then run 'Ubuntu isolated media subset' scripts/test-media-isolated.sh; else echo 'BLOCKED: isolated tests require Docker'; ready=0; fi
binary=$(mktemp "${TMPDIR:-/tmp}/pinet-media-arm64.XXXXXXXX") || exit 1
trap 'rm -f -- "$binary"' EXIT
run 'ARM64 cross-build (not hardware test)' env CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -o "$binary" ./cmd/pinet-traffic-observe
notrun 'Timestamp correctness under kernel queueing, clock jumps and finish queue draining'
notrun 'Resource monitor and independent automatic stop/fault injection'
notrun 'DNS and SNI lifecycle correlation including shared IPs'
notrun 'IPv4 UDP, IPv6 TCP, concurrency and flow overflow end-to-end'
notrun 'Phase-level IP/domain reports and JSON/CSV/Markdown consistency'
notrun 'Pi 3B 1/5/10/20 Mbps resource and loss validation'
notrun 'External hard timeout, output cap, control socket and safe teardown'
if (( ready )); then echo 'PASS: READY_FOR_VEHICLE_TEST'; exit 0; fi
echo 'NOT_RUN: READY_FOR_VEHICLE_TEST — necessary safety and validation items incomplete'; exit 1
