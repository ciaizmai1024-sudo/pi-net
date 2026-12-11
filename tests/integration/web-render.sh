#!/bin/sh
# Renders the embedded PiNet web UI against a real captured HTTP audit
# database and takes screenshots. Runs inside the ephemeral container created
# by scripts/test-web-render.sh, in its own mount and network namespace.
set -eu
PINET=${PINET:-/pinet-bin/pinet}
S=${SRC:-/tests}
APP=${APP:-$S/http-audit-app.py}
d=$(mktemp -d)
n=wxn
port=18098
srvport=18086
out=${OUT:-/work}
mkdir -p "$out"

cleanup() {
  for p in ${pinet:-} ${server:-}; do kill "$p" 2>/dev/null || true; done
  wait 2>/dev/null || true
  ip netns del "$n" 2>/dev/null || true
  ip link del wg0 2>/dev/null || true
}
trap cleanup EXIT INT TERM

ip netns add "$n"
ip link add wg0 type veth peer name wc0
ip link set wc0 netns "$n"
ip link set lo up
ip link set wg0 up
ip addr add 10.79.0.1/24 dev wg0
ip -n "$n" link set lo up
ip -n "$n" link set wc0 address 02:00:00:00:00:bb
ip -n "$n" addr add 10.79.0.2/24 dev wc0
ip -n "$n" link set wc0 up

head -c 32 /dev/urandom >"$d/k"
chmod 600 "$d/k"

python3 "$APP" server 10.79.0.1 "$srvport" >"$d/server.log" 2>&1 &
server=$!
i=0
until python3 -c "import socket;socket.create_connection(('10.79.0.1',$srvport),1).close()" 2>/dev/null; do
  i=$((i + 1)); [ "$i" -gt 40 ] && { echo "server not ready"; cat "$d/server.log"; exit 1; }; sleep 0.5
done

"$PINET" -db "$d/web.db" -port "$port" -http-capture-interface wg0 \
  -http-capture-client-ip 10.79.0.2 -http-capture-client-mac 02:00:00:00:00:bb \
  -http-capture-ports "$srvport" -http-audit-key-file "$d/k" \
  -http-capture-window-bytes 8192 -http-capture-history-bytes 2048 \
  -http-capture-max-flows 128 -http-capture-max-buffer-bytes 8388608 \
  -http-retention-days 7 >"$d/pinet.log" 2>&1 &
pinet=$!
echo "step: waiting for pinet API"
i=0
until python3 -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:$port/api/health',timeout=1)" 2>/dev/null; do
  i=$((i + 1)); [ "$i" -gt 60 ] && { echo "pinet API not up"; cat "$d/pinet.log"; exit 1; }; sleep 0.5
done

echo "step: http traffic"
ip netns exec "$n" timeout 60 python3 "$APP" client 10.79.0.1 "$srvport" plain >"$d/client.log" 2>&1 || { echo "client failed"; cat "$d/client.log"; exit 1; }
sleep 3

# --virtual-time-budget made headless Chromium finish before the SPA had
# fetched anything, so the plain load-and-capture path is used with retries.
CHROMIUM="chromium --headless=new --no-sandbox --disable-gpu --disable-dev-shm-usage --hide-scrollbars"
attempt=0
ready=0
while [ "$attempt" -lt 6 ]; do
  attempt=$((attempt + 1))
  echo "step: dom dump attempt $attempt"
  timeout 120 $CHROMIUM --window-size=1500,2600 --dump-dom "http://127.0.0.1:$port/#http-audit" >"$d/dom.html" 2>>"$d/chromium.log" || true
  if python3 -c 'import sys; h = open(sys.argv[1], encoding="utf-8", errors="replace").read(); raise SystemExit(0 if "iot102.music.126.net" in h and "persisted" not in "x" else 1)' "$d/dom.html"; then
    ready=$attempt
    break
  fi
  sleep 2
done
echo "dom_ready_after=$ready"
[ "$ready" -gt 0 ] || { echo "web page never rendered captured data"; tail -20 "$d/chromium.log"; }

echo "step: screenshots"
timeout 120 $CHROMIUM --window-size=1500,2600 --screenshot=/tmp/pinet-http-dashboard.png "http://127.0.0.1:$port/" >>"$d/chromium.log" 2>&1 || echo "dashboard shot failed"
timeout 120 $CHROMIUM --window-size=1500,4200 --screenshot=/tmp/pinet-http-audit-panel.png "http://127.0.0.1:$port/#http-audit" >>"$d/chromium.log" 2>&1 || echo "panel shot failed"
cp /tmp/pinet-http-dashboard.png /tmp/pinet-http-audit-panel.png "$out"/ 2>/dev/null || echo "screenshot copy failed"

python3 - "$d/dom.html" <<'PY'
import sys, re
html = open(sys.argv[1], encoding="utf-8", errors="replace").read()
text = re.sub(r"<[^>]+>", " ", html)
need = ["HTTP 审计", "iot102.music.126.net", "206", "不可用", "采集"]
missing = [n for n in need if n not in text and n not in html]
print("DOM bytes", len(html), "missing", missing)
for probe in ("keepalive.test", "chunked.test", "资源类别", "请求响应已关联", "队列深度", "内核丢包", "Range / Content-Range", "声明长度", "观测 TCP payload 字节"):
    print("probe", probe, probe in text or probe in html)
assert not missing, missing
PY
ls -l "$out"
echo WEB_RENDER_DONE
