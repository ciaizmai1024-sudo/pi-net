#!/usr/bin/sh
# Runs inside the ephemeral container created by scripts/test-http-audit-isolated.sh.
set -eu
PINET=${PINET:-${PINET_BIN:?set PINET or PINET_BIN}}
S=/tests
n=hxa
d=$(mktemp -d)
trap 'umount "$d/full" 2>/dev/null || true; ip netns del "$n" 2>/dev/null || true; ip link del hg0 2>/dev/null || true; rm -rf "$d" || true' EXIT INT TERM
rm -f "$d/pinet.log"
showlogs() {
  for f in pinet server server6 client v6-client netem-client mid-client mid; do
    echo "--- $f.log ---"
    tail -n 200 "$d/$f.log" 2>/dev/null || true
  done
}
waitapi() {
  i=0
  until python3 -c 'import urllib.request,sys; urllib.request.urlopen(sys.argv[1], timeout=1)' "http://127.0.0.1:$1/api/health" 2>/dev/null; do
    i=$((i + 1))
    if [ "$i" -gt 40 ]; then echo "API $1 did not start"; cat "${2:-/dev/null}" 2>/dev/null; return 1; fi
    sleep 0.5
  done
}
waitport() {
  i=0
  until python3 -c 'import socket,sys; socket.create_connection((sys.argv[1], int(sys.argv[2])), 1).close()' "$1" "$2" 2>/dev/null; do
    i=$((i + 1))
    [ "$i" -gt 40 ] && { showlogs; exit 1; }
    sleep 0.5
  done
}

ip netns add "$n"
ip link add hg0 type veth peer name hc0
ip link set hc0 netns "$n"
ip link set lo up
ip link set hg0 up
ip addr add 10.77.0.1/24 dev hg0
ip -6 addr add 2001:db8:77::1/64 dev hg0
ip -n "$n" link set lo up
ip -n "$n" link set hc0 address 02:00:00:00:00:02
ip -n "$n" addr add 10.77.0.2/24 dev hc0
ip -n "$n" -6 addr add 2001:db8:77::2/64 dev hc0
ip -n "$n" link set hc0 up

head -c 32 /dev/urandom >"$d/hmac.key"
chmod 0600 "$d/hmac.key"
echo wrongmode >"$d/weak.key"
chmod 0644 "$d/weak.key"
if "$PINET" -db "$d/weak.db" -port 18099 -http-capture-interface hg0 -http-capture-client-ip 10.77.0.2 -http-capture-client-mac 02:00:00:00:00:02 -http-capture-ports 18088 -http-audit-key-file "$d/weak.key" >"$d/weak.log" 2>&1; then
  echo "FAIL world-readable HMAC key accepted"
  exit 1
fi
grep -q '0700' "$d/weak.log" && echo PASS_KEY_PERMISSIONS

python3 "$S/http-audit-app.py" server 10.77.0.1 18088 >"$d/server.log" 2>&1 &
server=$!
waitport 10.77.0.1 18088
python3 "$S/http-audit-app.py" server6 "::" 18089 >"$d/server6.log" 2>&1 &
server6=$!
waitport 2001:db8:77::1 18089

# midstream: collector joins a connection whose handshake was already seen.
ip netns exec "$n" timeout 40 python3 "$S/http-audit-app.py" client 10.77.0.1 18088 midstream >"$d/mid-client.log" 2>&1 &
midclient=$!
sleep 2
"$PINET" -db "$d/mid.db" -port 18095 -http-capture-interface hg0 -http-capture-client-ip 10.77.0.2 -http-capture-client-mac 02:00:00:00:00:02 -http-capture-ports 18088 -http-audit-key-file "$d/hmac.key" >"$d/mid.log" 2>&1 &
midpinet=$!
waitapi 18095 "$d/mid.log" || exit 1
wait "$midclient" || true
sleep 2
python3 - "$d/mid.db" <<'PYV'
import json, sqlite3, sys, urllib.request
c = sqlite3.connect(sys.argv[1])
rows = list(c.execute("SELECT method, host, status, json_extract(payload,'$.completion') FROM http_events ORDER BY observed_at"))
print("MIDSTREAM_ROWS", rows)
s = json.load(urllib.request.urlopen("http://127.0.0.1:18095/api/http/stats", timeout=10))
print("MIDSTREAM direction_uncertain", s.get("direction_uncertain"), "trailing_acks", s.get("trailing_acks_untracked"),
      "parsed_requests", s.get("parsed_requests"), "persisted", s.get("persisted_total"), "non_http", s.get("non_http_packets"))
assert (s.get("direction_uncertain") or 0) >= 1
PYV
echo PASS_MIDSTREAM_DIRECTION_UNCERTAIN
kill "$midpinet" 2>/dev/null
wait "$midpinet" 2>/dev/null || true

"$PINET" -db "$d/audit.db" -port 18090 -http-capture-interface hg0 -http-capture-client-ip 10.77.0.2 -http-capture-client-ipv6 2001:db8:77::2 -http-capture-client-mac 02:00:00:00:00:02 -http-capture-ports 18088,18089 -http-audit-key-file "$d/hmac.key" -http-capture-window-bytes 4096 -http-capture-history-bytes 1024 -http-capture-max-flows 256 -http-capture-socket-buffer-bytes 33554432 -http-retention-days 7 >"$d/pinet.log" 2>&1 &
pinet=$!
waitapi 18090 "$d/pinet.log" || exit 1

ip netns exec "$n" timeout 60 python3 "$S/http-audit-app.py" client 10.77.0.1 18088 plain >"$d/client.log" 2>&1 || { showlogs; exit 1; }
sleep 1
ip netns exec "$n" timeout 30 python3 "$S/http-audit-app.py" client 2001:db8:77::1 18089 v6 >"$d/v6-client.log" 2>&1 || { showlogs; exit 1; }
sleep 3
python3 "$S/http-audit-verify.py" http://127.0.0.1:18090 "$d/audit.db" v4 || { showlogs; exit 1; }
python3 "$S/http-audit-verify.py" http://127.0.0.1:18090 "$d/audit.db" v6 || { showlogs; exit 1; }

# Receive path: batching must be active, packet times must come from the
# kernel, and the in-order pass-through must be the common case.
python3 - "$d/audit.db" <<'PYV'
import json, urllib.request
s = json.load(urllib.request.urlopen("http://127.0.0.1:18090/api/http/stats", timeout=10))
print("RECEIVE batch", s.get("batch_receive"), "slots", s.get("batch_slots"), "source", s.get("packet_timestamp_source"),
      "missing", s.get("packet_timestamps_missing"), "truncated", s.get("frames_truncated"),
      "direct", s.get("tcp_direct_segments"), "buffered", s.get("tcp_buffered_segments"),
      "window_overflows", s.get("tcp_window_overflows"), "discarded_bytes", s.get("tcp_discarded_bytes"),
      "sockbuf_want", s.get("socket_buffer_requested_bytes"), "sockbuf_effective", s.get("socket_buffer_effective_bytes"),
      "sockbuf_forced", s.get("socket_buffer_forced"))
assert s.get("batch_receive") is True, "recvmmsg batching is not active"
assert str(s.get("packet_timestamp_source") or "").startswith("so_timestampns"), s.get("packet_timestamp_source")
assert (s.get("packet_timestamps_missing") or 0) == 0, "kernel receive timestamps missing"
assert (s.get("tcp_direct_segments") or 0) > 0, "in-order pass-through never taken"
assert (s.get("frames_truncated") or 0) == 0, "frame buffers too small"
assert (s.get("socket_buffer_effective_bytes") or 0) >= (s.get("socket_buffer_requested_bytes") or 0)
PYV
echo PASS_RECEIVE_BATCHED_KERNEL_TIMED

# netem: loss, duplication and reordering must not fabricate or duplicate HTTP
# events. The scenario sends 8 KiB POST bodies so requests span several TCP
# segments.
run_netem() {
  profile=$1
  label=$2
  if ! ip netns exec "$n" tc qdisc add dev hc0 root netem $profile limit 10000 2>"$d/netem-$label.err"; then
    echo "NETEM_NOT_AVAILABLE ($label)"
    cat "$d/netem-$label.err"
    return 0
  fi
  before=$(python3 -c 'import json,urllib.request;print(json.dumps(json.load(urllib.request.urlopen("http://127.0.0.1:18090/api/http/stats", timeout=10))))')
  [ "$label" = reorder ] && HTTP_TEST_BODY_BYTES=16384
  HTTP_TEST_HOST="netem-$label.test" HTTP_TEST_BODY_BYTES="${HTTP_TEST_BODY_BYTES:-8192}" ip netns exec "$n" timeout 120 python3 "$S/http-audit-app.py" client 10.77.0.1 18088 netem >"$d/netem-$label-client.log" 2>&1 || true
  sleep 2
  BEFORE="$before" python3 - "$label" "$profile" <<'PYQ'
import json, os, sys, urllib.request
label, profile = sys.argv[1], sys.argv[2]
before = json.loads(os.environ["BEFORE"])
flows = "http://127.0.0.1:18090/api/http/flows?page_size=500&host=netem-%s.test" % label
rows = json.load(urllib.request.urlopen(flows, timeout=10))["flows"]
s = json.load(urllib.request.urlopen("http://127.0.0.1:18090/api/http/stats", timeout=10))
keys = ("tcp_retransmissions", "tcp_duplicate_retransmissions", "tcp_unverifiable_retransmissions",
        "tcp_overlap_conflicts", "tcp_out_of_order_segments", "errors", "flow_limit_rejections")
counters = {k: (s.get(k) or 0) - (before.get(k) or 0) for k in keys}
counters["packet_dropped"] = (s.get("packet_dropped") or 0) - (before.get("packet_dropped") or 0)
print("NETEM[%s] profile=%r rows=%d %s" % (label, profile, len(rows), counters))
assert all(f["method"] == "POST" for f in rows), rows[:2]
assert counters["packet_dropped"] == 0 and counters["errors"] == 0
assert counters["tcp_overlap_conflicts"] == 0 and counters["flow_limit_rejections"] == 0
# Anti-fabrication: the same transaction must never be persisted twice even
# though TCP retransmits and netem duplicates segments.
keys = [(f["flow_id"], f["target_hmac"]) for f in rows]
assert len(keys) == len(set(keys)), "duplicate HTTP transactions"
if label == "lossdup":
    # 5% loss can erase a request entirely; anything else must be observed.
    assert 17 <= len(rows) <= 20, len(rows)
    assert counters["tcp_retransmissions"] + counters["tcp_duplicate_retransmissions"] > 0
    assert counters["tcp_unverifiable_retransmissions"] >= 0
else:
    # Reordered segments must be reassembled exactly once; transactions that
    # never completed are reported incomplete, never guessed complete.
    assert 8 <= len(rows) <= 20, len(rows)
    assert counters["tcp_out_of_order_segments"] > 0
PYQ
  ip netns exec "$n" tc qdisc del dev hc0 root 2>/dev/null || true
  echo "PASS_NETEM_$label"
}
run_netem "loss 5% duplicate 5%" lossdup
run_netem "delay 5ms 10ms loss 3% duplicate 3% reorder 40%" reorder

kill "$pinet" 2>/dev/null
wait "$pinet" 2>/dev/null || true

# flow limit: exceeding the flow table is counted, not unbounded memory.
"$PINET" -db "$d/limit.db" -port 18091 -http-capture-interface hg0 -http-capture-client-ip 10.77.0.2 -http-capture-client-mac 02:00:00:00:00:02 -http-capture-ports 18088 -http-audit-key-file "$d/hmac.key" -http-capture-max-flows 2 -http-capture-window-bytes 2048 -http-capture-history-bytes 512 -http-capture-max-buffer-bytes 30000 >"$d/limit.log" 2>&1 &
pinet=$!
waitapi 18091 "$d/limit.log" || exit 1
ip netns exec "$n" timeout 60 python3 "$S/http-audit-app.py" client 10.77.0.1 18088 burst >"$d/limit-client.log" 2>&1
sleep 2
python3 - <<'PY'
import json, urllib.request
s = json.load(urllib.request.urlopen("http://127.0.0.1:18091/api/http/stats", timeout=10))
print("FLOW_LIMIT flow_limit_rejections", s.get("flow_limit_rejections"), "errors", s.get("errors"), "active_flows", s.get("active_flows"))
assert (s.get("flow_limit_rejections") or 0) > 0
PY
echo PASS_FLOW_LIMIT
kill "$pinet" 2>/dev/null
wait "$pinet" 2>/dev/null || true

# tiny queue: persistence failures must be observable and must not stop capture.
"$PINET" -db "$d/tiny.db" -port 18092 -http-capture-interface hg0 -http-capture-client-ip 10.77.0.2 -http-capture-client-mac 02:00:00:00:00:02 -http-capture-ports 18088 -http-audit-key-file "$d/hmac.key" -http-capture-queue-capacity 1 -http-capture-batch-size 2 >"$d/tiny.log" 2>&1 &
pinet=$!
waitapi 18092 "$d/tiny.log" || exit 1
ip netns exec "$n" timeout 30 python3 "$S/http-audit-app.py" client 10.77.0.1 18088 plain >"$d/tiny-client.log" 2>&1
sleep 2
python3 - <<'PY'
import json, urllib.request
s = json.load(urllib.request.urlopen("http://127.0.0.1:18092/api/http/stats", timeout=10))
print("TINY_QUEUE dropped", s.get("queue_dropped"), "depth", s.get("queue_depth"), "max", s.get("queue_max_depth"), "written", s.get("persisted_total"))
assert (s.get("queue_dropped") or 0) > 0
PY
echo PASS_QUEUE_OVERFLOW_COUNTED
kill "$pinet" 2>/dev/null
wait "$pinet" 2>/dev/null || true

# abnormal exit: SIGKILL must leave SQLite reopenable and queryable.
"$PINET" -db "$d/kill.db" -port 18094 -http-capture-interface hg0 -http-capture-client-ip 10.77.0.2 -http-capture-client-mac 02:00:00:00:00:02 -http-capture-ports 18088 -http-audit-key-file "$d/hmac.key" >"$d/kill.log" 2>&1 &
pinet=$!
waitapi 18094 "$d/kill.log" || exit 1
ip netns exec "$n" timeout 30 python3 "$S/http-audit-app.py" client 10.77.0.1 18088 plain >"$d/kill-client.log" 2>&1
sleep 1
kill -9 "$pinet" 2>/dev/null
sleep 1
python3 - "$d/kill.db" <<'PY'
import sqlite3, sys
c = sqlite3.connect(sys.argv[1])
ok = c.execute("PRAGMA integrity_check").fetchone()[0]
rows = c.execute("SELECT COUNT(*) FROM http_events").fetchone()[0]
print("KILL_DB integrity", ok, "rows", rows)
assert ok == "ok"
PY
echo PASS_SIGKILL_SQLITE_RECOVERY

# full filesystem: SQLite write failures must be counted and must not kill capture.
mkdir -p "$d/full"
if mount -t tmpfs -o size=256k tmpfs "$d/full"; then
  "$PINET" -db "$d/full/ro.db" -port 18093 -http-capture-interface hg0 -http-capture-client-ip 10.77.0.2 -http-capture-client-mac 02:00:00:00:00:02 -http-capture-ports 18088 -http-audit-key-file "$d/hmac.key" >"$d/full.log" 2>&1 &
  pinet=$!
  waitapi 18093 "$d/full.log" || { kill "$pinet" 2>/dev/null; umount "$d/full" 2>/dev/null || umount -l "$d/full" 2>/dev/null || true; exit 1; }
  i=0
  while [ "$i" -lt 6 ]; do
    ip netns exec "$n" timeout 30 python3 "$S/http-audit-app.py" client 10.77.0.1 18088 plain >"$d/full-client.log" 2>&1
    i=$((i + 1))
    sleep 2
    errors=$(python3 -c 'import json,urllib.request;print(json.load(urllib.request.urlopen("http://127.0.0.1:18093/api/http/stats", timeout=10)).get("sqlite_write_errors") or 0)')
    [ "$errors" -gt 0 ] && break
  done
  python3 - <<'PYV'
import http.client, json, urllib.request
c = http.client.HTTPConnection("127.0.0.1", 18093, timeout=10)
c.request("GET", "/api/health")
status = c.getresponse().status
s = json.load(urllib.request.urlopen("http://127.0.0.1:18093/api/http/stats", timeout=10))
print("FULL_FS health", status, "sqlite_write_errors", s.get("sqlite_write_errors"), "collector_running", s.get("collector_running"), "queue_dropped", s.get("queue_dropped"))
assert status == 200 and s.get("collector_running") is True
assert (s.get("sqlite_write_errors") or 0) > 0
PYV
  kill "$pinet" 2>/dev/null
  wait "$pinet" 2>/dev/null || true
  umount "$d/full" 2>/dev/null || umount -l "$d/full" 2>/dev/null || true
  echo PASS_SQLITE_FAILURE_ISOLATED
else
  echo FULL_FS_TMPFS_NOT_AVAILABLE
fi

echo HTTP_AUDIT_ISOLATED_E2E_DONE
exit 0
