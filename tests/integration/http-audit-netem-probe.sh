#!/usr/bin/sh
# Focused netem probe: POST bodies of 8 KiB through a impaired client->server
# direction so TCP reassembly, duplication and reordering counters are checked.
set -eu
PINET=${PINET:-}
d=$(mktemp -d)
n=hxn
ip netns add "$n"
ip link add hg0 type veth peer name hc0
ip link set hc0 netns "$n"
ip link set lo up; ip link set hg0 up
ip addr add 10.77.0.1/24 dev hg0
ip -n "$n" link set lo up
ip -n "$n" link set hc0 address 02:00:00:00:00:02
ip -n "$n" addr add 10.77.0.2/24 dev hc0
ip -n "$n" link set hc0 up
head -c 32 /dev/urandom >"$d/k"; chmod 600 "$d/k"
python3 /tests/http-audit-app.py server 10.77.0.1 18088 >"$d/server.log" 2>&1 &
i=0
until python3 -c 'import socket; socket.create_connection(("10.77.0.1",18088),1).close()' 2>/dev/null; do i=$((i+1)); if [ "$i" -gt 40 ]; then echo "server not ready"; cat "$d/server.log"; exit 1; fi; sleep 0.5; done
PROFILE=${PROFILE:-loss 5% duplicate 5% limit 10000}
ip netns exec "$n" tc qdisc add dev hc0 root netem $PROFILE
echo "PROFILE: $PROFILE"
"$PINET" -db "$d/n.db" -port 18096 -http-capture-interface hg0 -http-capture-client-ip 10.77.0.2 -http-capture-client-mac 02:00:00:00:00:02 -http-capture-ports 18088 -http-audit-key-file "$d/k" >"$d/p.log" 2>&1 &
sleep 2
echo "--- pinet log ---"; cat "$d/p.log"
ip netns exec "$n" ip route get 10.77.0.1 || true
ip netns exec "$n" timeout 60 python3 /tests/http-audit-app.py client 10.77.0.1 18088 netem >"$d/c.log" 2>&1 || true
echo CLIENT_DONE
head -5 "$d/c.log"; echo ...; tail -5 "$d/c.log"
tail -3 "$d/c.log"
sleep 2
python3 - <<'PY'
import json, urllib.request
rows = json.load(urllib.request.urlopen("http://127.0.0.1:18096/api/http/flows?page_size=500&host=netem.test", timeout=10))["flows"]
s = json.load(urllib.request.urlopen("http://127.0.0.1:18096/api/http/stats", timeout=10))
print("ROWS", len(rows), "statuses", sorted({str(f["status"]) for f in rows}), "completion", sorted({f["completion"] for f in rows}))
for k in ("tcp_retransmissions", "tcp_duplicate_retransmissions", "tcp_unverifiable_retransmissions", "tcp_out_of_order_segments", "tcp_overlap_conflicts", "packet_dropped", "errors", "received_packets"):
    print(k, s.get(k))
PY
kill $(pgrep -f 'pinet -db' 2>/dev/null) 2>/dev/null || true
