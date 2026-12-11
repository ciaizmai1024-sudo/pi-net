#!/bin/sh
set -eu
mount --make-rprivate /
n=phases$$; d=$(mktemp -d)
cleanup(){ kill ${server:-} 2>/dev/null || true; ip netns del "$n" 2>/dev/null || true; rm -rf "$d"; }
trap cleanup EXIT
ip netns add "$n"; ip link add pg0 type veth peer name pc0; ip link set pc0 netns "$n"; ip link set lo up; ip addr add 10.77.0.1/24 dev pg0; ip link set pg0 up; ip -n "$n" link set lo up; ip -n "$n" link set pc0 address 02:00:00:00:00:02; ip -n "$n" addr add 10.77.0.2/24 dev pc0; ip -n "$n" link set pc0 up
dd if=/dev/zero of="$d/sample.bin" bs=1024 count=32 2>/dev/null
busybox-extras httpd -f -p 10.77.0.1:18088 -h "$d" >"$d/http.log" 2>&1 & server=$!
{ echo baseline; sleep 2; ip netns exec "$n" wget -q -O /dev/null http://10.77.0.1:18088/sample.bin; echo play_1; sleep 2; ip netns exec "$n" wget -q -O /dev/null http://10.77.0.1:18088/sample.bin; echo play_2; sleep 2; ip netns exec "$n" wget -q -O /dev/null http://10.77.0.1:18088/sample.bin; echo finish; } | /tmp/pinet-traffic-observe -interface pg0 -client-ip 10.77.0.2 -client-mac 02:00:00:00:00:02 -duration 15s -interactive-stages >"$d/result.json"
python3 - "$d/result.json" <<'PY'
import json,sys
x=json.load(open(sys.argv[1])); print('PHASE_RESULT',[(p['name'],p['download_ip_bytes']) for p in x['phases']], 'drops',x['kernel_drops'],'finished',x['phase_finished']); assert x['phase_finished'] and [p['name'] for p in x['phases']]==['baseline','play_1','play_2'];assert all(p['download_ip_bytes']>32768 for p in x['phases'])
PY
echo ISOLATED_PHASE_TEST_PASS
