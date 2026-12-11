package telemetry

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func feedPieces(t *testing.T, s *HTTPStream, client bool, text string) {
	t.Helper()
	for i, c := range []byte(text) {
		if err := s.Feed(client, []byte{c}); err != nil {
			t.Fatalf("feed failed at %d: %v", i, err)
		}
	}
}
func TestHTTPStreamKeepAliveHeadRangeChunked(t *testing.T) {
	var events []HTTPTransaction
	s, err := NewHTTPStream(bytes.Repeat([]byte{'k'}, 32), 8, func(e HTTPTransaction) { events = append(events, e) })
	if err != nil {
		t.Fatal(err)
	}
	feedPieces(t, s, true, "HEAD /image.jpg?secret=one HTTP/1.1\r\nHost: media.example\r\nCookie: session=secret\r\n\r\nGET /song?secret=two HTTP/1.1\r\nHost: media.example\r\nRange: bytes=0-\r\n\r\nGET /stream HTTP/1.1\r\nHost: media.example\r\n\r\n")
	feedPieces(t, s, false, "HTTP/1.1 200 OK\r\nContent-Length: 99\r\n\r\nHTTP/1.1 206 Partial Content\r\nContent-Type: audio/mpeg\r\nContent-Length: 4\r\nContent-Range: bytes 0-3/4\r\nETag: \"secret-tag\"\r\n\r\nABCDHTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nXY\r\n3\r\nZ12\r\n0\r\nX-Ignore: secret-trailer\r\n\r\n")
	if len(events) != 3 {
		t.Fatalf("%+v", events)
	}
	if events[0].Request.Method != "HEAD" || events[0].Response.DeclaredContentLength == nil || *events[0].Response.DeclaredContentLength != 99 || events[1].Request.Range != "bytes=0-" || events[1].Response.Status != 206 || events[1].ETagHMAC == "" || events[1].Response.ETag != "" || events[2].Completion != "complete" {
		t.Fatalf("%+v", events)
	}
	raw, _ := json.Marshal(events)
	for _, secret := range []string{"secret-tag", "secret-trailer", "session=secret", "secret=one", "ABCD", "Z12"} {
		if bytes.Contains(raw, []byte(secret)) {
			t.Fatalf("secret leaked: %s", secret)
		}
	}
	s.Close()
}
func TestReassembledStreamHTTPTransaction(t *testing.T) {
	var events []HTTPTransaction
	stream, _ := NewHTTPStream(bytes.Repeat([]byte{'k'}, 32), 4, func(e HTTPTransaction) { events = append(events, e) })
	mgr, _ := NewTCPDuplexManager(1, 1024, 0, 4096, time.Second)
	key := TCPFlowKey{Source: netip.MustParseAddr("192.0.2.1"), Destination: netip.MustParseAddr("192.0.2.2"), SourcePort: 5555, DestinationPort: 80, Interface: "test0"}
	now := time.Now()
	cb := func(up bool, b []byte) error { return stream.Feed(up, b) }
	if _, err := mgr.Observe(key, true, 100, true, false, false, nil, now, cb); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.Observe(key, false, 200, true, false, false, nil, now, cb); err != nil {
		t.Fatal(err)
	}
	req := []byte("GET /song HTTP/1.1\r\nHost: x.test\r\nRange: bytes=0-\r\n\r\n")
	if _, err := mgr.Observe(key, true, 111, false, false, false, req[10:], now, cb); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.Observe(key, true, 101, false, false, false, req[:10], now, cb); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.Observe(key, true, 101, false, false, false, req, now, cb); err != nil {
		t.Fatal(err)
	}
	resp := []byte("HTTP/1.1 206 Partial Content\r\nContent-Length: 4\r\nContent-Range: bytes 0-3/4\r\n\r\nABCD")
	if _, err := mgr.Observe(key, false, 201, false, false, false, resp, now, cb); err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 || events[0].Response.Status != 206 || events[0].Request.Range != "bytes=0-" {
		t.Fatalf("%+v", events)
	}
	stream.Close()
}
func TestHTTPStreamIncompleteAndBounds(t *testing.T) {
	var events []HTTPTransaction
	s, _ := NewHTTPStream(bytes.Repeat([]byte{'k'}, 32), 1, func(e HTTPTransaction) { events = append(events, e) })
	feedPieces(t, s, true, "GET / HTTP/1.1\r\nHost: media.example\r\n\r\n")
	feedPieces(t, s, false, "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nAB")
	s.Close()
	if len(events) != 1 || events[0].Completion != "incomplete" || events[0].ResponseTCPBytes == 0 {
		t.Fatalf("%+v", events)
	}
	s, _ = NewHTTPStream(bytes.Repeat([]byte{'k'}, 32), 1, func(HTTPTransaction) {})
	if err := s.Feed(true, []byte(strings.Repeat("x", MaxHTTPHeaderBytes+1))); err == nil {
		t.Fatal("unbounded header")
	}
	s.Close()
}
func TestHTTPStream304AndInformational(t *testing.T) {
	var events []HTTPTransaction
	s, _ := NewHTTPStream(bytes.Repeat([]byte{'k'}, 32), 2, func(e HTTPTransaction) { events = append(events, e) })
	feedPieces(t, s, true, "GET / HTTP/1.1\r\nHost: x.test\r\n\r\n")
	feedPieces(t, s, false, "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 304 Not Modified\r\nContent-Length: 42\r\n\r\n")
	if len(events) != 1 || events[0].Response.Status != 304 || events[0].Response.DeclaredContentLength == nil || *events[0].Response.DeclaredContentLength != 42 {
		t.Fatalf("%+v", events)
	}
	s.Close()
}
func FuzzHTTPStream(f *testing.F) {
	f.Add(true, []byte("GET / HTTP/1.1\r\nHost: x.test\r\n\r\n"))
	f.Fuzz(func(t *testing.T, client bool, b []byte) {
		s, _ := NewHTTPStream(bytes.Repeat([]byte{'k'}, 32), 4, func(HTTPTransaction) {})
		_ = s.Feed(client, b)
		s.Close()
	})
}
