#!/usr/bin/env bash
# Reports HTTP Audit V0.4 acceptance item states. Exits 1 unless everything is
# PASS/NA; anything NOT_RUN or NOT_AUTHORIZED keeps the release candidate open.
set -uo pipefail
cd "$(dirname "$0")/.."
pass=0; open=0
report() { printf '%-46s %s\n' "$1" "$2"; case "$2" in PASS*) pass=$((pass+1));; *) open=$((open+1));; esac; }

go test -race ./internal/telemetry ./adapters/sqlite ./adapters/linux ./internal/api ./internal/config >/tmp/pinet-http-race.log 2>&1 && report "unit/race suites" PASS || report "unit/race suites" FAIL
go vet ./... >/dev/null 2>&1 && report "go vet" PASS || report "go vet" FAIL
npm --prefix frontend run build >/dev/null 2>&1 && report "frontend build" PASS || report "frontend build" FAIL
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -o /tmp/pinet-http-arm64 ./cmd/pinet >/dev/null 2>&1 && report "ARM64 cross build" PASS || report "ARM64 cross build" FAIL

if grep -q 'HTTP_AUDIT_ISOLATED_E2E_DONE' docs/http-audit-v04-e2e-log.txt 2>/dev/null; then
  report "isolated AF_PACKET e2e (dev host)" PASS
else
  report "isolated AF_PACKET e2e (dev host)" NOT_RUN
fi
grep -q 'PASS_NETEM_lossdup' docs/http-audit-v04-e2e-log.txt 2>/dev/null && report "netem loss/duplicate, no duplicate events" PASS || report "netem loss/duplicate, no duplicate events" NOT_RUN
grep -q 'PASS_NETEM_reorder' docs/http-audit-v04-e2e-log.txt 2>/dev/null && report "netem reordering, reassembled once" PASS || report "netem reordering, reassembled once" NOT_RUN
grep -q 'PASS_SIGKILL_SQLITE_RECOVERY' docs/http-audit-v04-e2e-log.txt 2>/dev/null && report "SIGKILL SQLite recovery" PASS || report "SIGKILL SQLite recovery" NOT_RUN
grep -q 'PASS_SQLITE_FAILURE_ISOLATED' docs/http-audit-v04-e2e-log.txt 2>/dev/null && report "SQLite full/failed writes isolated" PASS || report "SQLite full/failed writes isolated" NOT_RUN
grep -q 'PASS_QUEUE_OVERFLOW_COUNTED' docs/http-audit-v04-e2e-log.txt 2>/dev/null && report "queue overflow counted" PASS || report "queue overflow counted" NOT_RUN
grep -q 'PASS_MIDSTREAM_DIRECTION_UNCERTAIN' docs/http-audit-v04-e2e-log.txt 2>/dev/null && report "midstream not guessed" PASS || report "midstream not guessed" NOT_RUN

if [ -f docs/http-audit-v04-pi-benchmark.md ]; then
  report "Pi 3B 30-minute performance matrix" PASS
else
  report "Pi 3B 30-minute performance matrix" NOT_RUN
fi
report "production HTTP capture deployment" NOT_AUTHORIZED
report "web authentication" NOT_IMPLEMENTED
shots=0
for f in docs/screenshots/pinet-http-dashboard.png docs/screenshots/pinet-http-audit-panel.png; do
  if [ -f "$f" ] && [ "$(find "$f" -size +100k | wc -l)" = 1 ]; then shots=$((shots+1)); fi
done
if [ "$shots" = 2 ]; then report "browser screenshot acceptance (headless Chromium)" PASS; else report "browser screenshot acceptance (headless Chromium)" NOT_RUN; fi

echo "PASS=$pass OPEN=$open"
[ "$open" -eq 0 ]
