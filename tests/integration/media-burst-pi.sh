#!/bin/sh
# Pi 3B media burst benchmark. Runs only inside an isolated namespace/veth pair;
# production wlan0/eth1/wlan1 carry no test traffic.
#
#   sh tests/integration/media-burst-pi.sh LABEL MATRIX
#
# Reads resource headroom first and refuses to run when the machine is busy.
set -eu
d=/root/pinet-media-bench
label=${1:-run}
matrix=${2:-quick}
log=/root/pinet-media-bench-results/$label.log
mkdir -p /root/pinet-media-bench-results
{
  printf 'ready %s\n' "$(date -u +%FT%TZ)"  # UTC
  echo "binary_sha256=$(sha256sum $d/pinet | cut -d' ' -f1)"
  free -m | head -2 | tail -1
  cat /sys/class/thermal/thermal_zone0/temp
  vcgencmd get_throttled
  systemctl is-active pinet-domain-filter pinet-tls-audit tailscaled
  uptime
  # Refuse to start when the Pi has no headroom.
  available=$(free -m | awk '/^Mem:/{print $7}')
  temp=$(($(cat /sys/class/thermal/thermal_zone0/temp)/1000))
  load=$(cut -d' ' -f1 /proc/loadavg)
  busy=$(awk -v l="$load" 'BEGIN{print (l>1.5)?1:0}')
  [ "$available" -ge 250 ] || { echo "NOT_RUN low memory headroom ${available}MiB"; exit 3; }
  [ "$temp" -le 55 ] || { echo "NOT_RUN warm ${temp}C"; exit 3; }
  [ "$busy" = 0 ] || { echo "NOT_RUN busy load=$load"; exit 3; }

  # Remove leftovers from an earlier aborted run before creating the pair.
  for ns in mxb; do ip netns exec $ns ip link del mxc 2>/dev/null || true; done
  ip netns del mxb 2>/dev/null || true
  ip link del mxg 2>/dev/null || true
  ip netns add mxb
  ip link add name mxg type veth peer name mxc
  ip link set mxc netns mxb
  ip addr add 10.79.0.1/24 dev mxg
  ip netns exec mxb ip addr add 10.79.0.2/24 dev mxc
  ip netns exec mxb ip link set mxc address 02:00:00:00:00:aa
  ip netns exec mxb ip link set lo up
  ip link set mxg mtu 1500
  ip link set mxg up
  ip netns exec mxb ip link set mxc up

  rm -f /tmp/mxb.db /tmp/mxb.db-wal /tmp/mxb.db-shm /tmp/mxb.key
  printf '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n' >/tmp/mxb.key
  chmod 600 /tmp/mxb.key

  cd $d
  python3 media-bench.py --pinet $d/pinet --app $d/http-audit-app.py --iface mxg \
    --client-ip 10.79.0.2 --client-mac 02:00:00:00:00:aa --server-ip 10.79.0.1 --port 18199 \
    --api http://127.0.0.1:18299 --db /tmp/mxb.db --key /tmp/mxb.key --out $d/results --label "$label" \
    --matrix "$matrix" --client-ns mxb 2>&1
  echo "--- sqlite"
  python3 - "$d/results" <<'PY'
import sqlite3,sys,json,os
d=sys.argv[1]
c=sqlite3.connect('/tmp/mxb.db')
print('integrity',c.execute('PRAGMA integrity_check').fetchone()[0],
      'http_events',c.execute('select count(*) from http_events').fetchone()[0],
      'complete',c.execute("select count(*) from http_events where json_extract(payload,'$.request_response_status')='complete'").fetchone()[0],
      'incomplete',c.execute("select count(*) from http_events where json_extract(payload,'$.request_response_status')='incomplete'").fetchone()[0])
PY
  cp -a $d/results/. /root/pinet-media-bench-results/ 2>/dev/null || true
  cp /tmp/mxb.db /root/pinet-media-bench-results/$label.db 2>/dev/null || true
} >"$log" 2>&1
status=$?
for i in mxg; do ip link del $i 2>/dev/null || true; done
ip netns del mxb 2>/dev/null || true
{
  printf 'cleanup %s\n' "$(date -u +%FT%TZ)"  # UTC
  systemctl is-active pinet-domain-filter pinet-tls-audit tailscaled
  cat /sys/class/thermal/thermal_zone0/temp
  vcgencmd get_throttled
  free -m | head -2 | tail -1
  uptime
} >>"$log" 2>&1
cp -a $d/results/. /root/pinet-media-bench-results/ 2>/dev/null || true
echo "pi_media_bench status=$status label=$label log=$log"
exit $status
