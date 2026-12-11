#!/bin/sh
set -eu
mount --make-rprivate /
n=ipv6$$; d=$(mktemp -d)
cleanup(){ kill ${server:-} ${meter:-} 2>/dev/null || true; ip netns del "$n" 2>/dev/null || true; rm -rf "$d"; }
trap cleanup EXIT
ip netns add "$n"; ip link add pg0 type veth peer name pc0; ip link set pc0 netns "$n"; ip link set lo up; ip addr add 10.77.0.1/24 dev pg0; ip -6 addr add 2001:db8:77::1/64 dev pg0 nodad; ip link set pg0 up; ip -n "$n" link set lo up; ip -n "$n" link set pc0 address 02:00:00:00:00:02; ip -n "$n" addr add 10.77.0.2/24 dev pc0; ip -n "$n" -6 addr add 2001:db8:77::2/64 dev pc0 nodad; ip -n "$n" -6 addr add 2001:db8:77::3/64 dev pc0 nodad; ip -n "$n" link set pc0 up
python3 -c 'import socket; s=socket.socket(socket.AF_INET6,socket.SOCK_DGRAM);s.bind(("2001:db8:77::1",18088));exec("for i in range(2):\n data,addr=s.recvfrom(4096);s.sendto(data,addr)")' & server=$!
/tmp/pinet-traffic-observe -interface pg0 -client-ip 10.77.0.2 -client-mac 02:00:00:00:00:02 -include-ipv6 -duration 6s >"$d/result.json" & meter=$!
sleep 1
ip netns exec "$n" python3 -c 'import socket;exec("for addr in [\"2001:db8:77::2\",\"2001:db8:77::3\"]:\n s=socket.socket(socket.AF_INET6,socket.SOCK_DGRAM);s.settimeout(2);s.bind((addr,0));s.sendto(b\"hello\",(\"2001:db8:77::1\",18088));assert s.recv(32)==b\"hello\";s.close()")'
wait "$meter"; unset meter
python3 - "$d/result.json" <<'PY'
import json,sys
x=json.load(open(sys.argv[1]));f=[v for v in x['flows'] if v['remote_port']==18088];print('IPV6_UDP_FLOWS',[(v['client_ip'],v['upload_ip_bytes'],v['download_ip_bytes']) for v in f]);assert len(f)==2 and {v['client_ip'] for v in f}=={'2001:db8:77::2','2001:db8:77::3'} and all(v['upload_ip_bytes']>0 and v['download_ip_bytes']>0 for v in f)
PY
echo ISOLATED_IPV6_ADDRESS_CHANGE_PASS
