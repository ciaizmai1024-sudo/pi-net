#!/usr/bin/env python3
"""PiNet media burst benchmark driver.

Runs isolated veth scenarios through the real AF_PACKET -> TCP reassembly ->
HTTP parser -> async queue -> SQLite pipeline and records per-layer counters.

The caller is expected to run it inside its own network namespace (or a
container) with a veth pair; production interfaces are never touched.

Usage:
  media-bench.py --pinet PATH --app PATH --iface hg0 --client-ip IP \
      --client-mac MAC --server-ip IP --port N --api http://127.0.0.1:N \
      --db PATH --key PATH --out DIR [--label before] [--matrix quick|full]

Layers counted separately and never merged:
  afpacket socket drops   PACKET_STATISTICS, read only by the collector
  interface rx drops      /sys/class/net/<iface>/statistics
  tcp reassembly state    collector TCP counters
  queue drops             bounded persistence queue
  sqlite write errors     persistence failures
"""
import argparse
import json
import os
import socket
import subprocess
import sys
import threading
import time
import urllib.request

OBJECTS = {1.0: 1_200_000, 5.0: 6_000_000, 10.0: 9_736_403, 20.0: 9_736_403, 0.0: 9_736_403}
COUNTER_KEYS = (
    "received_packets", "packet_dropped", "packet_dropped_available",
    "interface_rx_packets_since_start", "interface_rx_dropped_since_start",
    "interface_rx_missed_errors_since_start", "interface_rx_errors_since_start",
    "interface_statistics_available",
    "persisted_total", "persisted_paired", "persisted_incomplete", "persisted_request_only",
    "total_http_transactions", "queue_dropped", "queue_depth", "queue_max_depth",
    "sqlite_write_errors", "sqlite_write_batches", "sqlite_write_latency_ms",
    "tcp_retransmissions", "tcp_duplicate_retransmissions", "tcp_unverifiable_retransmissions",
    "tcp_overlap_conflicts", "tcp_out_of_order_segments", "tcp_aggregated_segments",
    "tcp_stream_resets", "tcp_stream_timeouts", "tcp_buffered_bytes",
    "capture_errors", "rejected_frames", "non_http_packets", "direction_uncertain",
    "active_flows", "flow_limit_rejections", "trailing_acks_untracked",
    "socket_buffer_requested_bytes", "socket_buffer_effective_bytes",
)
DELTAS = (
    "received_packets", "packet_dropped", "interface_rx_packets_since_start",
    "interface_rx_dropped_since_start", "interface_rx_missed_errors_since_start",
    "interface_rx_errors_since_start", "persisted_total", "persisted_paired",
    "persisted_incomplete", "persisted_request_only", "total_http_transactions",
    "queue_dropped", "sqlite_write_errors", "tcp_retransmissions",
    "tcp_duplicate_retransmissions", "tcp_unverifiable_retransmissions",
    "tcp_overlap_conflicts", "tcp_out_of_order_segments", "tcp_aggregated_segments",
    "tcp_stream_resets", "capture_errors", "rejected_frames", "non_http_packets",
    "trailing_acks_untracked",
)


def api(base, path, timeout=4):
    try:
        with urllib.request.urlopen(base + path, timeout=timeout) as r:
            return json.load(r)
    except Exception as e:  # noqa: BLE001 - availability is itself a result
        return {"api_error": type(e).__name__}


def counters(a):
    return {k: a.get(k) for k in COUNTER_KEYS}


def proc_status(pid):
    try:
        with open("/proc/%d/stat" % pid) as f:
            parts = f.read().rsplit(") ", 1)[1].split()
        ticks = int(parts[11]) + int(parts[12])
        rss = 0
        with open("/proc/%d/status" % pid) as fh:
            for line in fh:
                if line.startswith("VmRSS:"):
                    rss = int(line.split()[1]) * 1024
                    break
        return ticks, rss
    except OSError:
        return 0, 0


def machine_cpu():
    try:
        with open("/proc/stat") as f:
            v = [int(x) for x in f.readline().split()[1:]]
        return sum(v), v[3] + v[4]
    except OSError:
        return 0, 0


def temperature():
    try:
        with open("/sys/class/thermal/thermal_zone0/temp") as f:
            return int(f.read().strip()) / 1000.0
    except OSError:
        return None


def throttle():
    try:
        r = subprocess.run(["vcgencmd", "get_throttled"], capture_output=True, text=True, timeout=5)
        return r.stdout.strip().split("=")[-1] or None
    except Exception:  # noqa: BLE001
        return None


class Sampler(threading.Thread):
    """One sample per second on a monotonic schedule; never blocks capture."""

    def __init__(self, pid, base, out):
        super().__init__(daemon=True)
        self.pid, self.base, self.out, self.stop = pid, base, out, threading.Event()
        self.samples = []

    def run(self):
        ticks0, rss0 = proc_status(self.pid)
        mtot0, midle0 = machine_cpu()
        wall0, prev_ticks, prev_wall, ptotal, pidle = time.monotonic(), ticks0, time.monotonic(), mtot0, midle0
        next_at = time.monotonic() + 1
        while not self.stop.is_set():
            time.sleep(max(0.0, next_at - time.monotonic()))
            next_at += 1.0
            now = time.monotonic()
            ticks, rss = proc_status(self.pid)
            mtot, midle = machine_cpu()
            stats = api(self.base, "/api/http/stats")
            cpu = 100.0 * (ticks - prev_ticks) / os.sysconf("SC_CLK_TCK") / max(0.001, now - prev_wall)
            busy = mtot - ptotal
            mcpu = 100.0 * (busy - (midle - pidle)) / busy if busy else 0.0
            self.samples.append({
                "t_seconds": round(now - wall0, 3),
                "interval_seconds": round(now - prev_wall, 3),
                "pinet_cpu_pct_of_one_core": round(cpu, 2),
                "pinet_rss_bytes": rss,
                "machine_cpu_pct": round(mcpu, 2),
                "temperature_c": temperature(),
                "throttled": throttle(),
                "collector_running": stats.get("collector_running"),
                "counters": counters(stats),
            })
            prev_ticks, prev_wall, ptotal, pidle = ticks, now, mtot, midle
        with open(self.out, "w") as f:
            for row in self.samples:
                f.write(json.dumps(row) + "\n")


def scenarios(matrix):
    rates = [1.0, 5.0, 10.0, 20.0, 0.0] if matrix == "full" else [5.0, 20.0, 0.0]
    out = []
    for rate in rates:
        for name, streams, stagger, kind in (("single97", 1, 0.0, "get"), ("triple97", 3, 0.0, "get"),
                                             ("triple97_staggered", 3, 1.5, "get"), ("range_segments", 3, 0.0, "range"),
                                             ("keepalive_long", 3, 0.0, "keepalive"), ("shortconn_burst", 12, 0.0, "short")):
            out.append((name, rate, streams, stagger, kind))
    return out


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--pinet", required=True)
    p.add_argument("--app", required=True)
    p.add_argument("--iface", required=True)
    p.add_argument("--client-ip", required=True)
    p.add_argument("--client-mac", required=True)
    p.add_argument("--server-ip", required=True)
    p.add_argument("--port", type=int, required=True)
    p.add_argument("--api", required=True)
    p.add_argument("--db", required=True)
    p.add_argument("--key", required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--client-ns", default="", help="run clients through ip netns exec NAME")
    p.add_argument("--label", default="run")
    p.add_argument("--matrix", default="quick", choices=["quick", "full"])
    p.add_argument("--window-bytes", type=int, default=16384)
    p.add_argument("--history-bytes", type=int, default=4096)
    p.add_argument("--socket-buffer", type=int, default=8388608)
    p.add_argument("--queue-capacity", type=int, default=512)
    p.add_argument("--batch-size", type=int, default=128)
    p.add_argument("--max-flows", type=int, default=256)
    args = p.parse_args()
    os.makedirs(args.out, exist_ok=True)

    port = args.api.rsplit(":", 1)[1]
    cmd = [args.pinet, "-db", args.db, "-port", port,
           "-http-capture-interface", args.iface, "-http-capture-client-ip", args.client_ip,
           "-http-capture-client-mac", args.client_mac, "-http-capture-ports", str(args.port),
           "-http-audit-key-file", args.key,
           "-http-capture-window-bytes", str(args.window_bytes), "-http-capture-history-bytes", str(args.history_bytes),
           "-http-capture-socket-buffer-bytes", str(args.socket_buffer), "-http-capture-queue-capacity", str(args.queue_capacity),
           "-http-capture-batch-size", str(args.batch_size), "-http-capture-max-flows", str(args.max_flows),
           "-http-capture-max-buffer-bytes", str(args.max_flows * 2 * (2 * args.window_bytes + args.history_bytes)),
           "-http-retention-days", "7"]
    log = open(os.path.join(args.out, "pinet-%s.log" % args.label), "w")
    pinet = subprocess.Popen(cmd, stdout=log, stderr=subprocess.STDOUT)
    server = None
    sampler = Sampler(pinet.pid, args.api, os.path.join(args.out, "resources-%s.jsonl" % args.label))
    results = []
    try:
        for _ in range(80):
            if "api_error" not in api(args.api, "/api/http/stats", timeout=1):
                break
            time.sleep(0.5)
        sampler.start()
        server = subprocess.Popen([sys.executable, args.app, "music-server", args.server_ip, str(args.port)],
                                  stdout=open(os.path.join(args.out, "server-%s.log" % args.label), "w"),
                                  stderr=subprocess.STDOUT)
        for _ in range(80):
            try:
                socket.create_connection((args.server_ip, args.port), 1).close()
                break
            except OSError:
                time.sleep(0.5)

        prefix = ["ip", "netns", "exec", args.client_ns] if args.client_ns else []
        for name, rate, streams, stagger, kind in scenarios(args.matrix):
            size = OBJECTS.get(rate, 9_736_403)
            if kind in ("short", "keepalive"):
                size = min(size, 400_000)
            before = api(args.api, "/api/http/stats")
            t0 = time.monotonic()
            env = dict(os.environ)
            env.update({"MUSIC_MBPS": str(rate), "MUSIC_BYTES": str(size), "MUSIC_STREAMS": str(streams),
                        "MUSIC_STAGGER": str(stagger), "MUSIC_KIND": kind})
            tag = "%s-%s" % (name, int(rate) if rate else "unshaped")
            with open(os.path.join(args.out, "client-%s.log" % tag), "w") as cl:
                rc = subprocess.run(prefix + [sys.executable, args.app, "music-client", args.server_ip, str(args.port)],
                                    env=env, stdout=cl, stderr=subprocess.STDOUT, timeout=400)
            wall = time.monotonic() - t0
            try:
                client_report = json.loads(open(os.path.join(args.out, "client-%s.log" % tag)).read().strip().splitlines()[-1])
            except Exception:  # noqa: BLE001
                client_report = {"error": "no client report"}
            time.sleep(2)
            after = api(args.api, "/api/http/stats")
            row = {"scenario": name, "rate_mbps_target_each": rate, "streams": streams,
                   "stagger_seconds": stagger, "kind": kind, "object_bytes": size,
                   "client_returncode": rc.returncode, "driver_wall_seconds": round(wall, 2),
                   "client": client_report, "before": counters(before), "after": counters(after)}
            for k in DELTAS:
                a, b = after.get(k), before.get(k)
                if isinstance(a, (int, float)) and isinstance(b, (int, float)):
                    row["delta_" + k] = a - b
            rss = [s["pinet_rss_bytes"] for s in sampler.samples if s["pinet_rss_bytes"]]
            cpu = [s["pinet_cpu_pct_of_one_core"] for s in sampler.samples]
            temp = [s["temperature_c"] for s in sampler.samples if s["temperature_c"]]
            row["max_pinet_rss_bytes"] = max(rss) if rss else None
            row["max_pinet_cpu_pct_of_one_core"] = max(cpu) if cpu else None
            row["max_temperature_c"] = max(temp) if temp else None
            row["throttled_last"] = sampler.samples[-1]["throttled"] if sampler.samples else None
            row["client_mbps_actual"] = client_report.get("aggregate_mbps")
            results.append(row)
            print(json.dumps(row, sort_keys=True), flush=True)
    finally:
        sampler.stop.set()
        time.sleep(1.3)
        for proc in (server, pinet):
            if proc is None:
                continue
            try:
                proc.terminate()
                proc.wait(timeout=20)
            except Exception as e:  # noqa: BLE001
                print("teardown_failed", type(e).__name__, e, flush=True)
        with open(os.path.join(args.out, "bench-%s.json" % args.label), "w") as f:
            json.dump({"scenarios": results, "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                       "pinet_argv": cmd}, f, indent=1)
    print("MEDIA_BENCH_DONE", args.label, flush=True)
    return 0 if all(r["client_returncode"] == 0 for r in results) and results else 1


if __name__ == "__main__":
    raise SystemExit(main())
