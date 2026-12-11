package telemetry

import (
	"bytes"
	"testing"
)

const mediaRequest = "GET /track?sig=SECRET-TRACK-0&bytes=9736403&mbps=20 HTTP/1.1\r\nHost: iot102.music.126.net\r\nUser-Agent: python-httpx\r\nRange: bytes=0-\r\n\r\n"

// mediaPair returns a server-direction TCP stream plus its HTTP parser with a
// request already parsed, matching what the duplex manager feeds in practice.
func mediaPair(b *testing.B, response string) (*TCPStream, *HTTPStream) {
	b.Helper()
	tcp, err := NewTCPStream(1, 16384, 4096)
	if err != nil {
		b.Fatal(err)
	}
	key := bytes.Repeat([]byte("k"), 32)
	http, err := NewHTTPStream(key, 8, func(HTTPTransaction) {})
	if err != nil {
		b.Fatal(err)
	}
	if err := http.Feed(true, []byte(mediaRequest)); err != nil {
		b.Fatal(err)
	}
	return tcp, http
}

// BenchmarkMediaBodyThroughput measures the steady-state cost of feeding one
// 9.7 MiB audio object through TCP reassembly into the HTTP/1 parser in
// MTU-sized in-order segments. This is the path that saturated one Raspberry
// Pi 3B core during a three-stream CDN burst.
func BenchmarkMediaBodyThroughput(b *testing.B) {
	body := make([]byte, 9736403)
	header := []byte("HTTP/1.1 206 Partial Content\r\nContent-Type: audio/mpeg\r\nContent-Length: 9736403\r\nContent-Range: bytes 0-9736402/9736403\r\n\r\n")
	b.SetBytes(int64(len(body)))
	segment := 1448
	for range b.N {
		tcp, http := mediaPair(b, "")
		var parsed, txns int
		http.emit = func(t HTTPTransaction) { txns++ }
		consume := func(p []byte) error {
			parsed += len(p)
			return http.Feed(false, p)
		}
		if _, err := tcp.Add(1, header, false, consume); err != nil {
			b.Fatal(err)
		}
		seq := uint32(1 + len(header))
		for off := 0; off < len(body); off += segment {
			n := min(segment, len(body)-off)
			if _, err := tcp.Add(seq, body[off:off+n], off+segment >= len(body), consume); err != nil {
				b.Fatal(err)
			}
			seq += uint32(n)
		}
		if st := tcp.Stats(); st.OverlapConflicts != 0 {
			b.Fatalf("conflicts=%d", st.OverlapConflicts)
		}
		http.Close()
		if parsed != len(header)+len(body) {
			b.Fatalf("parsed=%d want %d", parsed, len(header)+len(body))
		}
		if txns != 1 {
			b.Fatalf("transactions=%d", txns)
		}
	}
}

// BenchmarkMediaBodyGRO feeds the same object as socket-size (64 KiB)
// observations, which is what an offload-aggregated burst looks like at an
// AF_PACKET tap.
func BenchmarkMediaBodyGRO(b *testing.B) {
	body := make([]byte, 9736403)
	b.SetBytes(int64(len(body)))
	header := []byte("HTTP/1.1 206 Partial Content\r\nContent-Type: audio/mpeg\r\nContent-Length: 9736403\r\nContent-Range: bytes 0-9736402/9736403\r\n\r\n")
	for range b.N {
		tcp, http := mediaPair(b, "")
		var txns int
		http.emit = func(HTTPTransaction) { txns++ }
		if _, err := tcp.Add(1, header, false, func(p []byte) error { return http.Feed(false, p) }); err != nil {
			b.Fatal(err)
		}
		seq := uint32(1 + len(header))
		for off := 0; off < len(body); off += 65535 {
			n := min(65535, len(body)-off)
			if _, err := tcp.Add(seq, body[off:off+n], off+65535 >= len(body), func(p []byte) error { return http.Feed(false, p) }); err != nil {
				b.Fatal(err)
			}
			seq += uint32(n)
		}
		if txns != 1 {
			b.Fatalf("transactions=%d", txns)
		}
	}
}

// BenchmarkReorderedBody exercises the buffered slow path: every third segment
// arrives late, so nothing may take the in-order fast path.
func BenchmarkReorderedBody(b *testing.B) {
	body := make([]byte, 2_000_000)
	b.SetBytes(int64(len(body)))
	segment := 1448
	for range b.N {
		tcp, http := mediaPair(b, "")
		var txns int
		http.emit = func(HTTPTransaction) { txns++ }
		header := []byte("HTTP/1.1 200 OK\r\nContent-Type: audio/mpeg\r\nContent-Length: 2000000\r\n\r\n")
		if _, err := tcp.Add(1, header, false, func(p []byte) error { return http.Feed(false, p) }); err != nil {
			b.Fatal(err)
		}
		seq := uint32(1 + len(header))
		feed := func(at uint32, b []byte) error {
			_, err := tcp.Add(at, b, false, func(p []byte) error { return http.Feed(false, p) })
			return err
		}
		// A one-segment delay window: every third pair arrives reversed, which
		// keeps reassembly inside its window and exercises the buffered path.
		for off := 0; off < len(body); off += segment {
			n := min(segment, len(body)-off)
			next := off + segment
			if off%(3*segment) == 0 && next < len(body) {
				nn := min(segment, len(body)-next)
				if err := feed(seq+uint32(n), body[next:next+nn]); err != nil {
					b.Fatal(err)
				}
				if err := feed(seq, body[off:off+n]); err != nil {
					b.Fatal(err)
				}
				seq += uint32(n + nn)
				off = next + nn - segment
				continue
			}
			if err := feed(seq, body[off:off+n]); err != nil {
				b.Fatal(err)
			}
			seq += uint32(n)
		}
		if st := tcp.Stats(); st.OutOfOrderSegments == 0 || st.OverlapConflicts != 0 {
			b.Fatalf("stats %+v", st)
		}
		http.Close()
		if txns != 1 {
			b.Fatalf("transactions=%d", txns)
		}
	}
}
