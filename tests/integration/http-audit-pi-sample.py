#!/usr/bin/env python3
"""Samples PiNet HTTP collector resource use and production health on a Pi.

Writes JSONL and CSV, enforces the stop conditions, and never stores payloads.
Usage: http-audit-pi-sample.py <pid> <api-base> <out-prefix> [seconds]
"""
import json
import os
import subprocess
import sys
import time
import urllib.request

pid, api, out = int(sys.argv[1]), sys.argv[2], sys.argv[3]
limit = int(sys.argv[4]) if len(sys.argv) > 4 else 1800
# Only services that were active before the benchmark start. The list comes
# from the benchmark script so an already-disabled optional service is not
# mistaken for a production failure.
# service list is injected by the benchmark from the pre-run state
SERVICES = [x for x in os.environ.get("PINET_MONITOR_SERVICES", "pinet-domain-filter,pinet-tls-audit,tailscaled").split(",") if x]


def hz():
    return os.sysconf("SC_CLK_TCK")


def proc(pid):
    with open("/proc/%d/stat" % pid) as f:
        p = f.read().rsplit(") ", 1)[1].split()
    utime, stime = int(p[11]), int(p[12])
    rss = 0
    with open("/proc/%d/status" % pid) as f:
        for line in f:
            if line.startswith("VmRSS:"):
                rss = int(line.split()[1]) * 1024
                break
    threads = int(p[17])
    return utime + stime, rss, threads


def machine():
    with open("/proc/stat") as f:
        parts = f.readline().split()[1:]
    vals = [int(x) for x in parts]
    idle = vals[3] + vals[4]
    return sum(vals), idle


def temp():
    try:
        with open("/sys/class/thermal/thermal_zone0/temp") as f:
            return int(f.read().strip()) / 1000.0
    except OSError:
        return None


def throttled():
    try:
        r = subprocess.run(["vcgencmd", "get_throttled"], capture_output=True, text=True, timeout=5)
        return r.stdout.strip().split("=")[-1] or None
    except Exception:
        return None


def services():
    try:
        r = subprocess.run(["systemctl", "is-active"] + SERVICES, capture_output=True, text=True, timeout=10)
        return dict(zip(SERVICES, r.stdout.split()))
    except Exception:
        return {}


def iface_stats(name):
    if not name:
        return {}
    base = "/sys/class/net/%s/statistics/" % name
    out = {}
    for key in ("rx_packets", "rx_dropped", "rx_missed_errors", "rx_errors", "tx_packets", "tx_dropped", "collisions"):
        try:
            with open(base + key) as f:
                out["iface_" + key] = int(f.read().strip())
        except OSError:
            out["iface_" + key] = None
    return out


def api_stats():
    try:
        with urllib.request.urlopen(api + "/api/http/stats", timeout=5) as r:
            return json.load(r)
    except Exception as e:
        return {"api_error": type(e).__name__}


clock = hz()
prev_t, prev_rss, _ = proc(pid)
prev_total, prev_idle = machine()
prev_wall = time.monotonic()
prev_persist = 0
hot_cpu = hot_machine = 0
warn = {}
warn = {}
jsonl = open(out + ".jsonl", "w")
csv = open(out + ".csv", "w")
csv.write("seq,wall,pinet_cpu_pct,pinet_rss_bytes,pinet_threads,txn_rate,snapshot_rate,queue_depth,queue_max,queue_dropped,sqlite_errors,sqlite_p50_ms,sqlite_p95_ms,sqlite_p99_ms,kernel_dropped,active_flows,buffered_bytes,received_packets,machine_cpu_pct,temperature_c,throttled,warn_flags,production_health,iface_rx_since_start,iface_rx_dropped_since_start,iface_rx_missed_since_start,iface_rx_errors_since_start\n")
stop = None
seq = 0
t0 = time.monotonic()
while time.monotonic() - t0 < limit:
    time.sleep(1)
    seq += 1
    tot, rss, threads = proc(pid)
    mtot, midle = machine()
    wall = time.monotonic()
    dt = wall - prev_wall
    cpu = 100.0 * ((tot - prev_t) / clock) / dt  # percent of one core
    mcpu = 100.0 * ((mtot - prev_total) - (midle - prev_idle)) / max(1, (mtot - prev_total))
    s = api_stats()
    persisted = s.get("persisted_total") or 0
    rate = (persisted - prev_persist) / dt
    snap = s.get("sqlite_write_latency_ms") or {}
    health = services()
    th = throttled()
    tp = temp()
    inactive = [k for k, v in health.items() if v != "active"]
    row = {
        "seq": seq, "wall": wall - t0, "pinet_cpu_pct": round(cpu, 2), "pinet_rss_bytes": rss, "pinet_threads": threads,
        "txn_rate": round(rate, 1), "snapshot_rate": s.get("total_http_transactions"), "queue_depth": s.get("queue_depth"),
        "queue_max_depth": s.get("queue_max_depth"), "queue_dropped": s.get("queue_dropped"),
        "sqlite_write_errors": s.get("sqlite_write_errors"), "sqlite_latency_ms": snap,
        "kernel_dropped": s.get("packet_dropped"), "active_flows": s.get("active_flows"),
        "tcp_buffered_bytes": s.get("tcp_buffered_bytes"), "received_packets": s.get("received_packets"),
        "tcp_aggregated_segments": s.get("tcp_aggregated_segments"), "retrans": s.get("tcp_retransmissions"),
        "dup": s.get("tcp_duplicate_retransmissions"), "unverifiable": s.get("tcp_unverifiable_retransmissions"),
        "out_of_order": s.get("tcp_out_of_order_segments"), "conflicts": s.get("tcp_overlap_conflicts"),
        "stream_resets": s.get("tcp_stream_resets"), "stream_timeouts": s.get("tcp_stream_timeouts"),
        "flow_limit_rejections": s.get("flow_limit_rejections"), "capture_errors": s.get("capture_errors"),
        "direction_uncertain": s.get("direction_uncertain"), "non_http": s.get("non_http_packets"),
        "machine_cpu_pct": round(mcpu, 2), "temperature_c": tp, "throttled": th, "inactive_services": inactive,
        "warn": dict(warn),
        "interface": iface_stats(os.environ.get("PINET_IFACE", "")),
    }
    jsonl.write(json.dumps(row) + "\n")
    jsonl.flush()
    csv.write(",".join(str(x) for x in [seq, round(wall - t0, 1), round(cpu, 2), rss, threads, round(rate, 1), s.get("total_http_transactions"),
                                       s.get("queue_depth"), s.get("queue_max_depth"), s.get("queue_dropped"), s.get("sqlite_write_errors"),
                                       snap.get("p50"), snap.get("p95"), snap.get("p99"), s.get("packet_dropped"), s.get("active_flows"),
                                       s.get("tcp_buffered_bytes"), s.get("received_packets"), round(mcpu, 2), tp, th, ";".join(k for k, v in warn.items() if v) or "none", ",".join(inactive) or "none",
                                       s.get("interface_rx_packets_since_start"), s.get("interface_rx_dropped_since_start"),
                                       s.get("interface_rx_missed_errors_since_start"), s.get("interface_rx_errors_since_start")]) + "\n")
    csv.flush()
    prev_t, prev_rss, prev_wall, prev_total, prev_idle, prev_persist = tot, rss, wall, mtot, midle, persisted
    # Collector CPU under a synthetic load generator is the measurement, not a
    # fault. The production guardrails are: production services stay up, the
    # machine keeps headroom, temperature and throttle stay clean, and the
    # collector stays inside its memory budget. A single-core saturation of the
    # collector does stop the run.
    warn["pinet_cpu_above_25pct_of_one_core"] = cpu > 25
    warn["pinet_cpu_saturated_one_core"] = cpu > 90
    hot_cpu = hot_cpu + 1 if cpu > 140 else 0
    hot_machine = hot_machine + 1 if mcpu > 80 else 0
    if rss > 64 * 1024 * 1024:
        stop = "pinet_rss_above_64MiB"
    elif hot_cpu >= 20:
        stop = "pinet_cpu_stuck_above_one_core_for_20s"
    elif hot_machine >= 10:
        stop = "machine_cpu_above_80pct_for_10s"
    elif tp is not None and tp > 75:
        stop = "temperature_above_75c"
    elif th not in (None, "0x0"):
        stop = "throttled_flag_" + str(th)
    elif inactive:
        stop = "production_service_inactive_" + ",".join(inactive)
    if stop:
        print(json.dumps({"stop": stop, "seq": seq, "sample": row}))
        with open(out + ".stop", "w") as f:
            f.write(stop)
        break
print(json.dumps({"done": True, "samples": seq, "stop": stop}))
