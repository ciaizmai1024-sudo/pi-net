#!/bin/sh
set -eu
mount --make-rprivate /
n=long$$; d=$(mktemp -d)
cleanup(){ kill ${server:-} ${client:-} 2>/dev/null || true; ip netns del "$n" 2>/dev/null || true; rm -rf "$d"; }
trap cleanup EXIT
ip netns add "$n"; ip link add pg0 type veth peer name pc0; ip link set pc0 netns "$n"; ip link set lo up; ip addr add 10.77.0.1/24 dev pg0; ip link set pg0 up; ip -n "$n" link set lo up; ip -n "$n" link set pc0 address 02:00:00:00:00:02; ip -n "$n" addr add 10.77.0.2/24 dev pc0; ip -n "$n" link set pc0 up
python3 -c 'import socket,time; s=socket.socket();s.bind(("10.77.0.1",18088));s.listen();c,_=s.accept();time.sleep(1);[(c.sendall(bytes(16384)),time.sleep(3)) for i in range(3)];c.close()' & server=$!
(sleep 1; ip netns exec "$n" python3 -c 'import socket; s=socket.create_connection(("10.77.0.1",18088)); exec("while s.recv(65536): pass")') & client=$!
{ echo baseline; sleep 4; echo play_1; sleep 3; echo play_2; sleep 3; echo finish; } | "${OBSERVER:-/tmp/pinet-traffic-observe}" -interface pg0 -client-ip 10.77.0.2 -client-mac 02:00:00:00:00:02 -duration 15s -interactive-stages >"$d/result.json"
python3 - "$d/result.json" <<'PY'
import json,sys
x=json.load(open(sys.argv[1])); p=x['phases'];flows=[f for f in x['flows'] if f['remote_port']==18088];print('LONG_FLOW_PHASES',[(a['name'],a['download_ip_bytes']) for a in p],'matching_flows',len(flows),'drops',x['kernel_drops'],'timestamp_missing',x['timestamp_missing_packets'],'latency_samples',x['processing_latency_samples']);assert x['phase_finished'] and len(flows)==1 and len(p)==3 and all(a['download_ip_bytes']>=16384 for a in p);assert x['kernel_timestamps_enabled'] and x['timestamp_missing_packets']==0 and x['processing_latency_samples']>0
PY
echo ISOLATED_ONE_TCP_FLOW_THREE_PHASES_PASS
