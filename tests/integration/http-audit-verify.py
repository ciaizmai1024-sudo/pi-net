#!/usr/bin/env python3
"""Checks PiNet HTTP audit results through the loopback API and SQLite file.

Usage: verify.py <api-base> <sqlite-path> <v4|v6>
The v6 pass only asserts the IPv6 scenario, because that client run uses
different hosts.
"""
import json
import sqlite3
import sys
import urllib.parse
import urllib.request

API, DB, MODE = sys.argv[1], sys.argv[2], sys.argv[3]
CLIENT = "10.77.0.2" if MODE == "v4" else "2001:db8:77::2"


def flows(**q):
    q.setdefault("client_ip", CLIENT)
    q["page_size"] = 500
    url = API + "/api/http/flows?" + urllib.parse.urlencode(q)
    with urllib.request.urlopen(url, timeout=10) as r:
        return json.load(r)


stats = json.load(urllib.request.urlopen(API + "/api/http/stats", timeout=10))
rows = flows()["flows"]
by_host = {}
for f in rows:
    by_host.setdefault(f["host"], []).append(f)

problems = []


def check(name, cond, detail=""):
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else " :: " + json.dumps(detail)[:400]))
    if not cond:
        problems.append(name)


def first(host):
    return by_host.get(host, [None])[0]


if MODE == "v6":
    v6 = by_host.get("ipv6.test", [])
    check("ipv6_three_requests", len(v6) == 3 and all(f["client_ip"] == "2001:db8:77::2" for f in v6), [f["client_ip"] for f in v6])
    check("ipv6_all_paired", all(f["request_response_status"] == "paired" and f["completion"] == "complete" for f in v6), v6)
    check("ipv6_same_flow", len({f["flow_id"] for f in v6}) == 1, {f["flow_id"] for f in v6})
    post = by_host.get("post.test", [])
    check("post_204", len(post) == 1 and post[0]["method"] == "POST" and post[0]["status"] == 204 and post[0]["completion"] == "complete", post)
    check("no_query_secret_v6", all("SECRET-V6" not in json.dumps(f) for f in rows), None)
else:
    basic = by_host.get("basic.test", [])
    check("single_get_one_event", len(basic) == 1, len(basic))
    b = first("basic.test")
    check("single_get_paired", b and b["request_response_status"] == "paired" and b["completion"] == "complete", b)
    check("single_get_status_200", b and b["status"] == 200, b)
    check("single_get_declared_length", b and b["declared_content_length"] == 11, b)
    check("single_get_bytes_observed", b and (b["actual_tcp_payload_bytes_observed"] or 0) >= 11, b)
    check("target_hmac_stable", b and len(b["target_hmac"]) == 64, b)

    heads = [f for f in by_host.get("media.test", []) if f["method"] == "HEAD"]
    check("head_no_body", len(heads) == 1 and heads[0]["completion"] == "complete" and heads[0]["declared_content_length"] == 999, heads)

    keep = by_host.get("keepalive.test", [])
    check("keepalive_100_requests", len(keep) == 100, len(keep))
    check("keepalive_single_flow", len({f["flow_id"] for f in keep}) == 1, len({f["flow_id"] for f in keep}))
    check("keepalive_unique_hmacs", len({f["target_hmac"] for f in keep}) == 100, len({f["target_hmac"] for f in keep}))

    conc = by_host.get("concurrent.test", [])
    check("concurrent_20", len(conc) == 20, len(conc))
    check("concurrent_flows", len({f["flow_id"] for f in conc}) == 20, len({f["flow_id"] for f in conc}))

    cdn = by_host.get("iot102.music.126.net", [])
    full = [f for f in cdn if f["range"] == "bytes=0-"]
    check("cdn_two_requests", len(cdn) == 2, len(cdn))
    check("cdn_range_206", len(full) == 1 and full[0]["status"] == 206, full)
    m = full[0] if full else None
    check("cdn_method_get", m and m["method"] == "GET", m)
    check("cdn_audio_mime", m and m["content_type"] == "audio/mpeg", m)
    check("cdn_content_range", m and m["content_range"] == "bytes 0-9736402/9736403", m)
    check("cdn_declared_length", m and m["declared_content_length"] == 9736403, m)
    check("cdn_bytes_observed_at_least_declared", m and (m["actual_tcp_payload_bytes_observed"] or 0) >= 9736403, m)
    check("cdn_cache_control", m and m["cache_control"] == "max-age=31536000", m)
    check("cdn_age", m and m["age"] == "1", m)
    check("cdn_etag_hmac_only", m and len(m["etag_hmac"]) == 64 and "test-etag" not in json.dumps(m), m)
    check("cdn_same_connection", len({f["flow_id"] for f in cdn}) == 1, len({f["flow_id"] for f in cdn}))

    cond = [f for f in by_host.get("media.test", []) if f["status"] == 304]
    check("conditional_304", len(cond) == 1 and cond[0]["completion"] == "complete" and cond[0]["declared_content_length"] is None, cond)

    chunk = by_host.get("chunked.test", [])
    check("chunked_complete", len(chunk) == 1 and chunk[0]["completion"] == "complete" and chunk[0]["status"] == 200, chunk)

    seg = by_host.get("segmented.test", [])
    check("segmented_complete", len(seg) == 1 and seg[0]["completion"] == "complete" and seg[0]["declared_content_length"] == 5, seg)

    trunc = by_host.get("truncated.test", [])
    check("truncated_incomplete", len(trunc) == 1 and trunc[0]["request_response_status"] in ("incomplete", "request_only"), trunc)

    rst = by_host.get("rst.test", [])
    check("rst_request_recorded", len(rst) >= 1, len(rst))

# Secrets and bodies must never reach storage or the API.
with open(DB, "rb") as fh:
    blob = fh.read()
secrets = [b"SECRET-QUERY", b"SECRET-HEAD", b"SECRET-CDN", b"SECRET-V6", b"payload-secret", b"test-etag", b"hello world", b"trailer-secret"]
for secret in secrets:
    check("no_secret_in_db:" + secret.decode(errors="replace")[:12], secret not in blob)

check("capture_running", stats.get("collector_running") is True, stats.get("collector_running"))
check("key_configured", stats.get("key_configured") is True, stats.get("key_configured"))
check("kernel_drop_reported", "packet_dropped" in stats and stats["packet_dropped"] is not None, stats.get("packet_dropped"))
print("STATS " + json.dumps({k: stats[k] for k in sorted(stats) if stats[k] is not None}))
print("TOTAL_PERSISTED " + str(flows()["total"]))
if problems:
    print("HTTP_AUDIT_VERIFY_FAIL " + MODE + " " + ",".join(problems))
    sys.exit(1)
print("HTTP_AUDIT_VERIFY_PASS " + MODE)
