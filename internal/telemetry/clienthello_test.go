package telemetry

import (
	"crypto/tls"
	"io"
	"net"
	"testing"
	"time"
)

func TestParseRealClientHello(t *testing.T) {
	client, server := net.Pipe()
	defer server.Close()
	defer client.Close()
	go func() {
		c := tls.Client(client, &tls.Config{ServerName: "audit.example", NextProtos: []string{"h2", "http/1.1"}, MinVersion: tls.VersionTLS12})
		_ = c.SetDeadline(time.Now().Add(time.Second))
		_ = c.Handshake()
	}()
	header := make([]byte, 5)
	if _, err := io.ReadFull(server, header); err != nil {
		t.Fatal(err)
	}
	body := make([]byte, int(header[3])<<8|int(header[4]))
	if _, err := io.ReadFull(server, body); err != nil {
		t.Fatal(err)
	}
	record := append(header, body...)
	h, err := ParseClientHello(record)
	if err != nil {
		t.Fatal(err)
	}
	if h.SNI != "audit.example" || len(h.ALPN) != 2 || h.ALPN[0] != "h2" {
		t.Fatalf("%+v", h)
	}
	for i := 0; i < len(record); i++ {
		if _, err := ParseClientHello(record[:i]); err == nil {
			t.Fatalf("accepted truncation %d", i)
		}
	}
}
func FuzzClientHello(f *testing.F) {
	f.Add([]byte{22, 3, 3, 0, 0})
	f.Fuzz(func(t *testing.T, b []byte) { _, _ = ParseClientHello(b) })
}
