#!/bin/sh
# Pi 3B HTTP audit benchmark. Runs entirely inside its own network namespace
# and its own veth pair; production interfaces, DNS, firewall and services are
# only observed, never modified.
set -eu
BIN=${PINET:-/root/pinet-http-bench/pinet}
APP=${APP:-/root/pinet-http-bench/http-audit-app.py}
SAMP=${SAMP:-/root/pinet-http-bench/http-audit-pi-sample.py}
d=/tmp/pinet-http-bench
n=hxb
port=18097
srvport=18087
rm -rf "$d"
mkdir -p "$d"
TOTAL=${TOTAL:-1400}

prod() {
  systemctl is-active pinet-domain-filter pinet-tls-audit hysteria-server tailscaled 2>/dev/null | tr '\n' ' '
  printf '\n'
  python3 -c 'import json,urllib.request;d=json.load(urllib.request.urlopen("http://127.0.0.1:18081/api/tls/stats", timeout=5));print("tls_audit_api received_packets", d.get("received_packets"), "queue_drops", d.get("queue_drops"))' 2>/dev/null || echo "tls_audit_api unavailable"
  python3 -c "
import socket, struct
q = b'\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00' + b'\x07example\x03com\x00' + b'\x00\x01\x00\x01'
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(3)
s.sendto(q, ('100.64.66.1', 15353))
print('dns_filter response bytes', len(s.recv(512)))
" 2>/dev/null || echo "dns_filter not answering"
  vcgencmd get_throttled 2>/dev/null || true
  cat /sys/class/thermal/thermal_zone0/temp 2>/dev/null || true
  free -m | head -2 | tr '\n' '|'
  printf '\n'
}

cleanup() {
  [ -n "${sampler:-}" ] && kill "$sampler" 2>/dev/null || true
  [ -n "${pinet:-}" ] && kill "$pinet" 2>/dev/null || true
  [ -n "${server:-}" ] && kill "$server" 2>/dev/null || true
  wait 2>/dev/null || true
  ip netns del "$n" 2>/dev/null || true
  ip link del hg0 2>/dev/null || true
  mkdir -p /root/pinet-http-bench-results
  cp -a "$d"/. /root/pinet-http-bench-results/ 2>/dev/null || true
}
trap cleanup EXIT INT TERM

# /tmp is already tmpfs on this Pi; keep the SQLite file there for speed and
# copy the result files to persistent storage at the end.
echo "== production before" | tee "$d/production.txt"
prod >>"$d/production.txt" 2>&1

ip netns add "$n"
ip link add hg0 type veth peer name hc0
ip link set hc0 netns "$n"
ip link set lo up
ip link set hg0 up
ip addr add 10.78.0.1/24 dev hg0
ip -n "$n" link set lo up
ip -n "$n" link set hc0 address 02:00:00:00:00:aa
ip -n "$n" addr add 10.78.0.2/24 dev hc0
ip -n "$n" link set hc0 up

head -c 32 /dev/urandom >"$d/k"
chmod 600 "$d/k"

python3 "$APP" server 10.78.0.1 "$srvport" >"$d/server.log" 2>&1 &
server=$!
i=0
until python3 -c "import socket;socket.create_connection(('10.78.0.1',$srvport),1).close()" 2>/dev/null; do
  i=$((i + 1)); [ "$i" -gt 40 ] && { echo "server not ready"; cat "$d/server.log"; exit 1; }; sleep 0.5
done

"$BIN" -db "$d/bench.db" -port "$port" -http-capture-interface hg0 \
  -http-capture-client-ip 10.78.0.2 -http-capture-client-mac 02:00:00:00:00:aa \
  -http-capture-ports "$srvport" -http-audit-key-file "$d/k" \
  -http-capture-window-bytes 16384 -http-capture-history-bytes 4096 \
  -http-capture-max-flows 256 -http-capture-max-buffer-bytes 20971520 \
  -http-capture-queue-capacity 512 -http-capture-batch-size 128 \
  -http-capture-socket-buffer-bytes 8388608 -http-retention-days 7 \
  >"$d/pinet.log" 2>&1 &
pinet=$!
i=0
until python3 -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:$port/api/health',timeout=1)" 2>/dev/null; do
  i=$((i + 1)); [ "$i" -gt 60 ] && { echo "pinet API not up"; cat "$d/pinet.log"; exit 1; }; sleep 0.5
done

active_services=""
for unit in pinet-domain-filter pinet-tls-audit hysteria-server tailscaled; do
  if [ "$(systemctl is-active "$unit" 2>/dev/null)" = active ]; then
    active_services="$active_services,$unit"
  fi
done
active_services=${active_services#,}
PINET_MONITOR_SERVICES="$active_services" PINET_IFACE=hg0 python3 "$SAMP" "$pinet" "http://127.0.0.1:$port" "$d/sample" "$TOTAL" >"$d/sampler.log" 2>&1 &
sampler=$!

phase() {
  label=$1; shift
  conc=$1; shift; secs=$1; shift; pace=$1; shift
  echo "$(date -u +%FT%TZ) phase=$label concurrency=$conc seconds=$secs pace=$pace" | tee -a "$d/phases.txt"
  BENCH_SECONDS="$secs" BENCH_PACE_SECONDS="$pace" BENCH_CONCURRENCY="$conc" \
    ip netns exec "$n" timeout "$((secs + 60))" python3 "$APP" client 10.78.0.1 "$srvport" bench >"$d/client-$label.log" 2>&1 || echo "client $label exited $?" | tee -a "$d/phases.txt"
  sleep 3
  python3 - "$label" "$port" >>"$d/phases.txt" <<PYQ
import json, urllib.request
s = json.load(urllib.request.urlopen("http://127.0.0.1:$port/api/http/stats", timeout=5))
keys = ("persisted_total", "persisted_paired", "persisted_incomplete", "persisted_request_only", "total_http_transactions",
        "queue_depth", "queue_max_depth", "queue_dropped", "sqlite_write_errors", "sqlite_write_batches",
        "packet_dropped", "active_flows", "tcp_buffered_bytes", "tcp_aggregated_segments", "tcp_retransmissions",
        "tcp_duplicate_retransmissions", "tcp_unverifiable_retransmissions", "tcp_out_of_order_segments",
        "tcp_overlap_conflicts", "tcp_stream_resets", "tcp_stream_timeouts", "flow_limit_rejections",
        "capture_errors", "direction_uncertain", "non_http_packets", "received_packets", "rejected_frames")
print("  phase=$label " + " ".join("%s=%s" % (k, s.get(k)) for k in keys))
print("  phase=$label latency=%s" % (s.get("sqlite_write_latency_ms"),))
PYQ
}

# CDN throughput phase: three simultaneous 9.7 MiB music responses.
cdn() {
  echo "$(date -u +%FT%TZ) phase=cdn" | tee -a "$d/phases.txt"
  cdnpids=""
  i=0
  while [ "$i" -lt 3 ]; do
    i=$((i + 1))
    ip netns exec "$n" timeout 120 python3 "$APP" client 10.78.0.1 "$srvport" cdn >"$d/client-cdn$i.log" 2>&1 &
    cdnpids="$cdnpids $!"
  done
  for p in $cdnpids; do wait "$p" || true; done
  sleep 3
  python3 - <<PYQ
import json, urllib.request
s = json.load(urllib.request.urlopen("http://127.0.0.1:$port/api/http/stats", timeout=5))
print("  phase=cdn persisted=%s aggregated=%s buffered=%s dropped=%s queue_max=%s" % (
    s.get("persisted_total"), s.get("tcp_aggregated_segments"), s.get("tcp_buffered_bytes"),
    s.get("packet_dropped"), s.get("queue_max_depth")))
PYQ
}

phase pilot 5 "${PILOT_DUR:-30}" 0.5
phase c10 10 "${C10_DUR:-180}" 0.5
phase c50 50 "${C50_DUR:-180}" 0.5
phase c100 100 "${C100_DUR:-180}" 0.5
cdn
phase steady 20 "${STEADY_DUR:-300}" 0.5

python3 - <<PYQ
import json, urllib.request
s = json.load(urllib.request.urlopen("http://127.0.0.1:$port/api/http/stats", timeout=5))
json.dump(s, open("$d/final-stats.json", "w"), indent=1, sort_keys=True)
print("FINAL_STATS", json.dumps({k: s.get(k) for k in ("persisted_total", "persisted_paired", "persisted_incomplete",
      "persisted_request_only", "queue_dropped", "sqlite_write_errors", "packet_dropped", "tcp_overlap_conflicts",
      "flow_limit_rejections", "capture_errors")}))
PYQ
python3 - "$d/bench.db" <<'PYQ'
import sqlite3, sys
c = sqlite3.connect(sys.argv[1])
print("SQLITE_ROWS", c.execute("SELECT COUNT(*) FROM http_events").fetchone()[0],
      "integrity", c.execute("PRAGMA integrity_check").fetchone()[0])
PYQ
kill "$pinet" 2>/dev/null
sleep 2
kill "$sampler" 2>/dev/null || true
echo "== production after" >>"$d/production.txt"
prod >>"$d/production.txt" 2>&1
echo PI_HTTP_BENCH_DONE
