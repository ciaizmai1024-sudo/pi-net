#!/usr/bin/env python3
"""Stand-in for the gateway DNS inventory API and the TLS audit API.

The media experiment reads those two inventories over loopback. During isolated
render tests there is no gateway and no TLS audit service, so this file serves a
fixed inventory with the same JSON shapes, including per-answer TTLs. It does not
invent evidence the real services would not publish, and it never touches the
real gateway.
"""
import json
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

NOW = time.time()


def dns_payload():
    iso = lambda offset: time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(NOW + offset)) + ".000000Z"
    return [
        {"timestamp": iso(-120), "client_mac": "02:00:00:00:00:bb", "client_ip": "10.79.0.2",
         "resolver_ip": "10.79.0.9", "domain": "iot102.music.126.net", "type": "A", "id": 1, "client_port": 40001,
         "response_timestamp": iso(-119), "response_code": "NOERROR", "answer_count": 1,
         "resolved_ips": [{"ip": "10.79.0.1", "ttl": 300}]},
        {"timestamp": iso(-110), "client_mac": "02:00:00:00:00:bb", "client_ip": "10.79.0.2",
         "resolver_ip": "10.79.0.9", "domain": "iot201.music.126.net", "type": "A", "id": 2, "client_port": 40002,
         "response_timestamp": iso(-109), "response_code": "NOERROR", "answer_count": 1,
         "resolved_ips": [{"ip": "10.79.0.1", "ttl": 300}]},
        {"timestamp": iso(-60), "client_mac": "02:00:00:00:00:bb", "client_ip": "10.79.0.2",
         "resolver_ip": "10.79.0.9", "domain": "expired.example", "type": "A", "id": 3, "client_port": 40003,
         "response_timestamp": iso(-59), "response_code": "NOERROR", "answer_count": 1,
         "resolved_ips": [{"ip": "10.79.0.7", "ttl": 5}]},
        {"timestamp": iso(-30), "client_mac": "02:00:00:00:00:bb", "client_ip": "10.79.0.2",
         "resolver_ip": "10.79.0.9", "domain": "lookup-only.example", "type": "AAAA", "id": 4, "client_port": 40004},
    ]


def tls_payload():
    iso = lambda offset: time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(NOW + offset)) + ".000000Z"
    return {"total": 3, "flows": [
        {"id": "a" * 32, "timestamp": iso(-100), "client_ip": "10.79.0.2", "client_mac": "02:00:00:00:00:bb",
         "destination_ip": "10.79.0.3", "source_port": 41001, "destination_port": 443, "interface": "mxg",
         "transport": "TCP", "sni": "openapi.music.163.com", "alpn_offered": ["h2", "http/1.1"],
         "ech_present": False, "packets_observed": 12, "bytes_observed": 2400,
         "parse_status": "sni_visible", "observation_source": "passive_tcp_payload_prefix"},
        {"id": "b" * 32, "timestamp": iso(-90), "client_ip": "10.79.0.2", "client_mac": "02:00:00:00:00:bb",
         "destination_ip": "10.79.0.4", "source_port": 41002, "destination_port": 443, "interface": "mxg",
         "transport": "TCP", "sni": "outer.example-cloud.net", "ech_present": True, "packets_observed": 9,
         "bytes_observed": 1800, "parse_status": "ech_offered_outer_sni_only",
         "observation_source": "passive_tcp_payload_prefix"},
    ]}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path.startswith("/api/dns/queries"):
            body, code = json.dumps(dns_payload()), 200
        elif self.path.startswith("/api/tls/flows"):
            body, code = json.dumps(tls_payload()), 200
        elif self.path.startswith("/api/health"):
            body, code = json.dumps({"status": "ok"}), 200
        else:
            body, code = json.dumps({"error": "not found"}), 404
        raw = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


def serve(port):
    srv = ThreadingHTTPServer(("127.0.0.1", int(port)), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def main():
    if len(sys.argv) < 3:
        print("usage: media-fake-services.py <dns-port> <tls-port>", file=sys.stderr)
        return 2
    dns, tls = serve(sys.argv[1]), serve(sys.argv[2])
    print("fake evidence services ready on %s %s" % (dns.server_address, tls.server_address), flush=True)
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    sys.exit(main())
