#!/usr/bin/env python3
"""Isolated HTTP/1 test source and traffic driver for PiNet HTTP audit e2e.

Modes:
  server <ip> <port>   serve the synthetic scenario responses
  client <ip> <port>   drive the client side scenarios
All content is synthetic; no real vehicle or account data is involved.
"""
import http.client
import http.server
import os
import socket
import struct
import sys
import threading
import time

BODY = b"hello world"
AUDIO = b"\x00" * 9736403
RANGE_BODY = 1048576


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def _send(self, status, headers, body=b""):
        self.send_response(status)
        for k, v in headers.items():
            self.send_header(k, v)
        self.end_headers()
        if body:
            self.wfile.write(body)

    def _media(self, status, extra, body_len, body=b""):
        h = {
            "Content-Type": "audio/mpeg",
            "Accept-Ranges": "bytes",
            "Cache-Control": "max-age=31536000",
            "ETag": "test-etag",
            "Age": "1",
        }
        h.update(extra)
        self._send(status, h, body if body else b"\x00" * body_len)

    def do_GET(self):
        p = self.path
        if p.startswith("/basic"):
            self._send(200, {"Content-Type": "text/plain", "Content-Length": str(len(BODY))}, BODY)
        elif p.startswith("/music-file"):
            rng = self.headers.get("Range", "bytes=0-")
            if rng == "bytes=0-":
                self._media(206, {"Content-Length": str(len(AUDIO)), "Content-Range": "bytes 0-9736402/9736403"}, 0, AUDIO)
            else:
                self._media(206, {"Content-Length": str(RANGE_BODY), "Content-Range": "bytes 0-%d/9736403" % (RANGE_BODY - 1)}, 0, b"\x00" * RANGE_BODY)
        elif p.startswith("/cond"):
            self._send(304, {}, b"")
        elif p.startswith("/chunked"):
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            for chunk in (b"abc", b"defgh"):
                self.wfile.write(b"%x\r\n%s\r\n" % (len(chunk), chunk))
            self.wfile.write(b"0\r\nX-Test-Trailer: trailer-secret\r\n\r\n")
        elif p.startswith("/segmented"):
            self.wfile.write(b"HTTP/1.1 200 OK\r\nCont")
            time.sleep(0.15)
            self.wfile.write(b"ent-Type: text/plain\r\nContent-Le")
            time.sleep(0.15)
            self.wfile.write(b"ngth: 5\r\n\r\n12345")
            self.wfile.flush()
        elif p.startswith("/truncated"):
            self.wfile.write(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 100\r\n\r\n0123456789")
            self.wfile.flush()
            self.close_connection = True
        elif p.startswith("/rst"):
            self._send(200, {"Content-Type": "text/plain", "Content-Length": "2"}, b"ok")
        else:  # /k<n>, /concurrent<n>, /netem<n>, /midstream
            self._send(200, {"Content-Type": "text/plain", "Content-Length": "2"}, b"ok")

    def do_HEAD(self):
        self._send(200, {"Content-Type": "audio/mpeg", "Content-Length": "999"}, b"")

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        self.rfile.read(n)
        self._send(204, {}, b"")


def serve(ip, port, v6=False):
    cls = type("S", (http.server.ThreadingHTTPServer,), {"address_family": __import__("socket").AF_INET6}) if v6 else http.server.ThreadingHTTPServer
    s = cls((ip, int(port)), Handler)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    return s


def drive(ip, port, mode):
    def req(conn, method, path, host, headers=None, body=None):
        conn.request(method, path, body=body, headers={"Host": host, **(headers or {})})
        r = conn.getresponse()
        body = r.read()
        return r.status, len(body)

    results = []
    if mode in ("plain", "midstream"):
        c = http.client.HTTPConnection(ip, int(port), timeout=60 if mode == "midstream" else 20)
        if mode == "plain":
            results.append(("basic",) + req(c, "GET", "/basic?token=SECRET-QUERY", "basic.test"))
            results.append(("head",) + req(c, "HEAD", "/head.mp3?sig=SECRET-HEAD", "media.test"))
            for i in range(100):
                results.append(("keepalive%d" % i,) + req(c, "GET", "/k%d" % i, "keepalive.test"))
            c.close()

            c = http.client.HTTPConnection(ip, int(port), timeout=30)
            results.append(("cdn_full",) + req(c, "GET", "/music-file?signature=SECRET-CDN", "iot102.music.126.net", {"Range": "bytes=0-"}))
            results.append(("cdn_range",) + req(c, "GET", "/music-file?signature=SECRET-CDN2", "iot102.music.126.net", {"Range": "bytes=10880-"}))
            results.append(("conditional",) + req(c, "GET", "/cond.mp3", "media.test", {"If-None-Match": "test-etag"}))
            results.append(("chunked",) + req(c, "GET", "/chunked", "chunked.test"))
            results.append(("segmented",) + req(c, "GET", "/segmented", "segmented.test"))
            c.close()

            # The server truncates this response so the observer must see an
            # incomplete transaction.
            s = socket.create_connection((ip, int(port)), timeout=20)
            s.sendall(b"GET /truncated HTTP/1.1\r\nHost: truncated.test\r\n\r\n")
            got = b""
            try:
                while len(got) < 200:
                    b = s.recv(4096)
                    if not b:
                        break
                    got += b
            except OSError:
                pass
            s.close()
            results.append(("truncated", 200, len(got)))

            # RST before any response byte: the request must still be recorded.
            s = socket.create_connection((ip, int(port)), timeout=20)
            s.sendall(b"GET /reset-me HTTP/1.1\r\nHost: rst.test\r\n\r\n")
            s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            s.close()
            results.append(("rst", "reset"))

            concurrent = 20
            threads, out = [], []

            def one(i):
                try:
                    out.append(_one(ip, port, "/c%d" % i, "concurrent.test"))
                except Exception as e:
                    out.append(("error", type(e).__name__))

            for i in range(concurrent):
                t = threading.Thread(target=one, args=(i,))
                t.start()
                threads.append(t)
            for t in threads:
                t.join()
            results.extend(("concurrent%d" % i, r) for i, r in enumerate(out))
        else:
            # The collector starts during this pause, joining an established
            # connection whose handshake it never saw.
            req(c, "GET", "/mid-setup", "midstream.test")
            time.sleep(5)
            results.append(("mid-after",) + req(c, "GET", "/mid-after", "midstream.test"))
            c.close()

    if mode == "bench":
        duration = float(os.environ.get("BENCH_SECONDS", "120"))
        pace = float(os.environ.get("BENCH_PACE_SECONDS", "0.5"))
        concurrency = int(os.environ.get("BENCH_CONCURRENCY", "10"))
        deadline = time.monotonic() + duration
        stop = threading.Event()
        counts = [0] * concurrency
        errors = [[] for _ in range(concurrency)]

        def worker(idx):
            c = http.client.HTTPConnection(ip, int(port), timeout=20)
            n = 0
            try:
                while not stop.is_set() and time.monotonic() < deadline:
                    req(c, "GET", "/bench%d-%d?token=SECRET-BENCH" % (idx, n), "bench.test")
                    n += 1
                    counts[idx] = n
                    if n % 25 == 0:
                        c.close()
                        c = http.client.HTTPConnection(ip, int(port), timeout=20)
                    time.sleep(pace)
            except Exception as e:
                errors[idx].append(type(e).__name__)
                c.close()

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(concurrency)]
        for t in threads:
            t.start()
        while any(t.is_alive() for t in threads):
            time.sleep(1)
        stop.set()
        for t in threads:
            t.join()
        results.append(("bench_concurrency", concurrency, "requests", sum(counts), "errors", [e for x in errors for e in x][:5]))

    if mode == "cdn":
        c = http.client.HTTPConnection(ip, int(port), timeout=120)
        results.append(("cdn_full",) + req(c, "GET", "/music-file?signature=SECRET-CDN", "iot102.music.126.net", {"Range": "bytes=0-"}))
        c.close()

    if mode == "burst":
        # 20 simultaneous keep-alive connections, held open so the collector's
        # flow table must exceed its configured limit.
        threads, out, barrier = [], [], threading.Barrier(20)

        def one(i):
            c = http.client.HTTPConnection(ip, int(port), timeout=20)
            try:
                req(c, "GET", "/burst%d" % i, "burst.test")
                barrier.wait(timeout=15)
                time.sleep(2)
                req(c, "GET", "/burst%d-2" % i, "burst.test")
                out.append(("ok", i))
            except Exception as e:
                out.append(("error", i, type(e).__name__))
            finally:
                c.close()

        for i in range(20):
            t = threading.Thread(target=one, args=(i,))
            t.start()
            threads.append(t)
        for t in threads:
            t.join()
        results.extend(out)

    if mode == "netem":
        # Multi-segment POST bodies so loss, duplication and reordering reach
        # payload segments rather than only single-packet requests.
        for i in range(20):
            c = http.client.HTTPConnection(ip, int(port), timeout=30)
            try:
                results.append(("netem%d" % i,) + req(c, "POST", "/netem%d?token=SECRET-NETEM-%d" % (i, i), os.environ.get("HTTP_TEST_HOST", "netem.test"),
                                {"Content-Type": "application/octet-stream"}, b"x" * int(os.environ.get("HTTP_TEST_BODY_BYTES", "8192"))))
            except Exception as e:
                results.append(("netem%d" % i, "error", type(e).__name__))
            finally:
                c.close()

    if mode == "v6":
        c = http.client.HTTPConnection(ip, int(port), timeout=20)
        for i in range(3):
            results.append(("v6_%d" % i,) + req(c, "GET", "/ipv6?token=SECRET-V6-%d" % i, "ipv6.test"))
        c.request("POST", "/post", body=b"payload-secret", headers={"Host": "post.test", "Content-Type": "text/plain", "Content-Length": "14"})
        r = c.getresponse()
        r.read()
        results.append(("post", r.status))
        c.close()

    for r in results:
        print(r)


def _one(ip, port, path, host):
    c = http.client.HTTPConnection(ip, int(port), timeout=20)
    try:
        c.request("GET", path, headers={"Host": host})
        r = c.getresponse()
        r.read()
        return r.status
    finally:
        c.close()


if __name__ == "__main__":
    what = sys.argv[1]
    if what in ("server", "server6"):
        serve(sys.argv[2], sys.argv[3], v6=what == "server6")
        while True:
            time.sleep(1)
    else:
        drive(sys.argv[2], sys.argv[3], sys.argv[4] if len(sys.argv) > 4 else "plain")
