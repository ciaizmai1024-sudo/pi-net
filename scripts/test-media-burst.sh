#!/bin/bash
# Isolated media burst benchmark on the development host: an ephemeral Docker
# container with its own mount and network namespaces plus a veth pair. The
# client lives in a child namespace; only hg0/gc0 see test traffic.
set -euo pipefail
cd "$(dirname "$0")/.."
label=${1:-run}
matrix=${2:-quick}
mkdir -p docs/media-burst
docker run --rm --privileged --network bridge \
  -v /tmp/pinet-e2e:/hostbin/pinet:ro \
  -v "$PWD/tests/integration":/tests:ro \
  -v "$PWD/docs/media-burst":/out \
  alpine:3.22 sh -ec '
    apk add --no-cache iproute2 python3 util-linux procps coreutils >/dev/null
    n=media-burst
    ip netns add "$n"
    ip link add name hg0 type veth peer name gc0
    ip link set gc0 netns "$n"
    ip link set lo up
    ip link set hg0 up
    ip addr add 10.77.0.1/24 dev hg0
    ip netns exec "$n" ip link set gc0 name gc0
    ip netns exec "$n" ip addr add 10.77.0.2/24 dev gc0
    ip netns exec "$n" ip link set gc0 address 02:00:00:00:00:02
    ip netns exec "$n" ip link set lo up
    ip netns exec "$n" ip link set gc0 up
    d=/tmp/mb
    mkdir -p "$d"
    rm -f "$d/b.db" "$d/b.key"
    printf "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n" >"$d/b.key"
    chmod 600 "$d/b.key"
    # The client side of the veth is in the child namespace; move the driver
    # there too so MUSIC_* env and the python client are launched with it.
    cat >"$d/run.sh" <<EOF
exec python3 /tests/media-bench.py --pinet /hostbin/pinet --app /tests/http-audit-app.py \\
  --iface hg0 --client-ip 10.77.0.2 --client-mac 02:00:00:00:00:02 --server-ip 10.77.0.1 --port 18198 \\
  --api http://127.0.0.1:18298 --db $d/b.db --key $d/b.key --out $d --label '"$label"' --matrix '"$matrix"' \
  --client-ns $n
EOF
    sh "$d/run.sh" 2>&1
    python3 - <<PY
import sqlite3
c=sqlite3.connect("$d/b.db")
print("integrity",c.execute("PRAGMA integrity_check").fetchone()[0],
      "http_events",c.execute("select count(*) from http_events").fetchone()[0],
      "complete",c.execute("select count(*) from http_events where json_extract(payload,'$.request_response_status')=(?)",("complete",)).fetchone()[0],
      "incomplete",c.execute("select count(*) from http_events where json_extract(payload,'$.request_response_status')=(?)",("incomplete",)).fetchone()[0])
PY
    cp -a "$d"/. /out/ 2>/dev/null || true
    ip netns del "$n" 2>/dev/null || true
    ip link del hg0 2>/dev/null || true
  '
status=$?
echo "dev_media_burst status=$status label=$label"
exit $status
