#!/bin/sh
# Renders the media experiment panel in headless Chromium against a real
# pinet-media run: AF_PACKET capture on a veth pair, synthetic NetEase-style
# music traffic in its own network namespace, stand-in DNS and TLS inventory
# services on loopback, and real phase marks through pinet-media-mark.
# Runs inside the ephemeral container created by scripts/test-media-web-render.sh.
set -eu
MEDIA=${MEDIA:-/pinet-bin/pinet-media}
MARK=${MARK:-/pinet-bin/pinet-media-mark}
S=${SRC:-/tests}
APP=${APP:-$S/http-audit-app.py}
FAKE=${FAKE:-$S/media-fake-services.py}
d=$(mktemp -d)
n=mxn
apiport=18092
srvport=18199
dnsport=18080
tlsport=18081
out=${OUT:-/work}
mkdir -p "$out"

cleanup() {
  # Everything the container writes is root-owned; widen it on exit, whatever
  # happened inside, so a normal host user can re-run the harness by hand.
  chmod -R 777 "$out" 2>/dev/null || true
  for p in ${media:-} ${server:-} ${fake:-}; do kill "$p" 2>/dev/null || true; done
  wait 2>/dev/null || true
  ip netns del "$n" 2>/dev/null || true
  ip link del mg0 2>/dev/null || true
}
trap cleanup EXIT INT TERM

ip netns add "$n"
ip link add mg0 type veth peer name mc0
ip link set mc0 netns "$n"
ip link set lo up
ip link set mg0 up
ip addr add 10.79.0.1/24 dev mg0
ip -n "$n" link set lo up
ip -n "$n" link set mc0 address 02:00:00:00:00:bb
ip -n "$n" addr add 10.79.0.2/24 dev mc0
ip -n "$n" link set mc0 up

head -c 32 /dev/urandom >"$d/k"
chmod 600 "$d/k"

python3 "$FAKE" "$dnsport" "$tlsport" >"$d/fake.log" 2>&1 &
fake=$!
i=0
until python3 -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:$dnsport/api/health',timeout=1)" 2>/dev/null \
  && python3 -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:$tlsport/api/health',timeout=1)" 2>/dev/null; do
  i=$((i + 1)); [ "$i" -gt 40 ] && { echo "evidence services not ready"; cat "$d/fake.log"; exit 1; }; sleep 0.5
done

MUSIC_BYTES=400000 MUSIC_MBPS=6 python3 "$APP" music-server 10.79.0.1 "$srvport" >"$d/server.log" 2>&1 &
server=$!
i=0
until python3 -c "import socket;socket.create_connection(('10.79.0.1',$srvport),1).close()" 2>/dev/null; do
  i=$((i + 1)); [ "$i" -gt 40 ] && { echo "music server not ready"; cat "$d/server.log"; exit 1; }; sleep 0.5
done

"$MEDIA" -interface mg0 -client-ip 10.79.0.2 -client-mac 02:00:00:00:00:bb -ports "$srvport" \
  -db "$d/media.db" -key-file "$d/k" -api "127.0.0.1:$apiport" \
  -dns-api "http://127.0.0.1:$dnsport" -tls-api "http://127.0.0.1:$tlsport" -correlation-interval 2s \
  -report-dir "$out/media-report" -report-transactions 5000 \
  -max-flows 64 -window-bytes 16384 -history-bytes 4096 -max-duration 10m \
  -monitor-interval 1s >"$d/media.log" 2>&1 &
media=$!
echo "step: waiting for experiment API"
i=0
until python3 -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:$apiport/api/media/health',timeout=1)" 2>/dev/null; do
  i=$((i + 1)); [ "$i" -gt 60 ] && { echo "experiment API not up"; cat "$d/media.log"; exit 1; }; sleep 0.5
done

mark() {
  echo "step: mark $1"
  "$MARK" -api "http://127.0.0.1:$apiport" "$1" >"$d/mark-$1.json" 2>&1 || {
    echo "mark $1 refused:"; cat "$d/mark-$1.json"; }
}

play() {
  kind=$1; streams=$2
  echo "step: music traffic kind=$kind streams=$streams"
  ip netns exec "$n" env MUSIC_KIND="$kind" MUSIC_STREAMS="$streams" MUSIC_BYTES=400000 MUSIC_MBPS=6 MUSIC_STAGGER=0.3 \
    timeout 120 python3 "$APP" music-client 10.79.0.1 "$srvport" >"$d/client-$kind.log" 2>&1 || {
    echo "music client failed"; cat "$d/client-$kind.log"; exit 1; }
  sleep 2
}

mark play_start
play get 2
mark play_stable
sleep 2
mark play_stop
mark repeat_start
play range 1
mark repeat_stable
sleep 2
mark finished

echo "step: report files"
python3 -c "
import json,urllib.request
req = urllib.request.Request('http://127.0.0.1:$apiport/api/media/report', method='POST')
print(json.dumps(json.load(urllib.request.urlopen(req, timeout=10)), sort_keys=True)[:400])
" || echo "report write failed"
sleep 1
# The report directory is written 0750 by the experiment process. Widen it here so
# the harness artifacts stay reviewable on the host without changing what the
# process itself writes in production.
chmod -R a+rX "$out/media-report" 2>/dev/null || true

CHROMIUM="chromium --headless=new --no-sandbox --disable-gpu --disable-dev-shm-usage --hide-scrollbars"
# A plain load-and-dump can capture the page before the SPA has finished its
# first poll, so the harness walks a few wait strategies and remembers which one
# actually rendered. --virtual-time-budget starved the SPA during the HTTP audit
# acceptance, so it is only tried after the plain load.
flags_for() {
  case "$1" in
    1) echo '' ;;
    2) echo '--virtual-time-budget=8000' ;;
    3) echo '--timeout=8000' ;;
    4) echo '--virtual-time-budget=15000' ;;
    *) echo '--timeout=15000' ;;
  esac
}
attempt=0
ready=0
goodflags=''
while [ "$attempt" -lt 5 ]; do
  attempt=$((attempt + 1))
  extra=$(flags_for "$attempt")
  echo "step: dom dump attempt $attempt $extra"
  # The panel renders this label only after the experiment API answered, so it is
  # a real readiness signal. The domain name alone would pass a naive check: it
  # also appears in an unrelated filter placeholder on the same page.
  timeout 150 $CHROMIUM $extra --window-size=1500,3000 --dump-dom "http://127.0.0.1:$apiport/#media-experiment" >"$d/dom.html" 2>>"$d/chromium.log" || true
  if python3 -c 'import sys; h=open(sys.argv[1],encoding="utf-8",errors="replace").read(); raise SystemExit(0 if "HTTP Host" in h and "iot102.music.126.net" in h else 1)' "$d/dom.html"; then
    ready=$attempt
    goodflags=$extra
    break
  fi
  sleep 2
done
echo "dom_ready_after=$ready flags=[$goodflags]"
[ "$ready" -gt 0 ] || { echo "media panel never rendered experiment data"; tail -20 "$d/chromium.log" || true; }

echo "step: screenshots"
timeout 150 $CHROMIUM $goodflags --window-size=1500,4200 --screenshot=/tmp/pinet-media-experiment-panel.png "http://127.0.0.1:$apiport/#media-experiment" >>"$d/chromium.log" 2>&1 || echo "panel shot failed"
cp /tmp/pinet-media-experiment-panel.png "$out"/ 2>/dev/null || echo "screenshot copy failed"

cp "$d/dom.html" "$out/media-dom.html" 2>/dev/null || true
python3 - "$d/dom.html" "$out" <<'PY'
import json, re, sys, pathlib
html = open(sys.argv[1], encoding="utf-8", errors="replace").read()
report_dir = pathlib.Path(sys.argv[2], "media-report")
inner = sorted(p.name for p in report_dir.glob("*")) if report_dir.exists() else []
print("report_dir", inner)
run_dir = report_dir / inner[-1] if inner else None
if run_dir:
    data = json.loads((run_dir / "report.json").read_text())
    print("phases", [p["phase"] for p in data["phase_ranges"]])
    print("phase_totals", [(p["phase"], p["observed_packets"], p["http_requests"]) for p in data["phase_totals"]])
    print("analysis", [(a["domain"], a["proof"], a["transactions"], a["shared_ip"] if "shared_ip" in a else None) for a in data["http_analysis"]])
    print("candidates", [(c["kind"], c["domain"], c["phases"]) for c in data["repeat_play_candidates"]])
    marks = data["timeline"].get("marks") or []
    print("marks", len(marks), "rejected", len(data["timeline"].get("rejected_marks") or []))
    print("mark_clocks", [(m.get("phase"), m.get("clock_source"), m.get("boundary_uncertain")) for m in marks])
    print("loss", {k: v for k, v in data["loss_layers"].items() if "available" in k or k in ("tcp_retransmitted_segments_observed", "persistence_queue_dropped", "sqlite_write_errors", "timestamp_source")})
    # Whether PACKET_STATISTICS exists is a property of the kernel the run happens
    # on: the Pi 3B kernel does not provide it, a container host kernel usually
    # does. Both cases must be reported rather than assumed.
    print("afpacket_counter_available", data["loss_layers"]["afpacket_counter_available"])

text = re.sub(r"<[^>]+>", " ", html)
need = ["媒体流量实验", "阶段时间线", "play_start", "repeat_stable", "iot102.music.126.net",
        "HTTP Host 头（直接观测）", "直接观测", "重复播放候选", "证据来源", "dns", "不可用",
        "方法边界", "内核包接收时间"]
missing = [n for n in need if n not in text and n not in html]
print("DOM bytes", len(html), "missing", missing)
print("DOM text head:", text[:600].replace("\n", " "))
for probe in ("ETag 校验串重复", "声明字节区间重叠", "同一请求目标重复", "该阶段有流量但无新事务",
              "AF_PACKET 套接字丢包", "网卡丢包", "payload 上行", "观测 payload 合计", "声明长度合计",
              "节流标志", "时钟跳变", "共享地址"):
    print("probe", probe, probe in text or probe in html)
assert not missing, missing
files = sorted(p.name for p in pathlib.Path(sys.argv[2]).glob("*"))
print("artifacts", files)
assert inner, "no report files written"
written = sorted(p.name for p in run_dir.glob("*"))
print("report files", written)
for name in ("report.md", "report.json", "timeline.json", "samples.jsonl", "CHECKSUMS.txt"):
    assert name in written, name
print("report.md head:")
print("\n".join((run_dir / "report.md").read_text().splitlines()[:14]))
phases = [p["phase"] for p in data["phase_ranges"]]
assert "play_start" in phases and "repeat_stable" in phases, phases
assert data["http_analysis"], "no per-name analysis"
assert any(c["kind"] == "etag_reused" for c in data["repeat_play_candidates"]), data["repeat_play_candidates"]
assert data["loss_layers"]["interface_counter_available"], "interface counters should be available here"
assert data["loss_layers"]["persistence_queue_dropped"] == 0, data["loss_layers"]
assert data["loss_layers"]["sqlite_write_errors"] == 0, data["loss_layers"]
assert any(m.get("clock_source") == "kernel_packet_clock" for m in marks), marks
assert len(marks) == 6, marks
PY
ls -l "$out"
# Everything written by the container lands as root-owned; widen it so a normal
# host user can re-run the harness without cleaning up by hand.
chmod -R a+rwX "$out" 2>/dev/null || true
echo MEDIA_WEB_RENDER_DONE
