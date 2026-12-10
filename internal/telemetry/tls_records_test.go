package telemetry

import (
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"
)

func TestClientHelloAcrossRecordsAndChunks(t *testing.T) {
	c, s := net.Pipe()
	defer c.Close()
	defer s.Close()
	go func() {
		x := tls.Client(c, &tls.Config{ServerName: "audit.example", NextProtos: []string{"h2"}})
		_ = x.SetDeadline(time.Now().Add(time.Second))
		_ = x.Handshake()
	}()
	hdr := make([]byte, 5)
	if _, e := io.ReadFull(s, hdr); e != nil {
		t.Fatal(e)
	}
	body := make([]byte, int(binary.BigEndian.Uint16(hdr[3:])))
	if _, e := io.ReadFull(s, body); e != nil {
		t.Fatal(e)
	}
	split := len(body) / 2
	var raw []byte
	for _, part := range [][]byte{body[:split], body[split:]} {
		h := []byte{22, 3, 3, 0, 0}
		binary.BigEndian.PutUint16(h[3:], uint16(len(part)))
		raw = append(raw, h...)
		raw = append(raw, part...)
	}
	var a ClientHelloRecords
	for i := 0; i < len(raw); i++ {
		got, done, e := a.Add(raw[i : i+1])
		if e != nil {
			t.Fatal(e)
		}
		if done {
			if i != len(raw)-1 || got.SNI != "audit.example" || len(got.ALPN) != 1 || got.ALPN[0] != "h2" {
				t.Fatalf("unexpected %+v", got)
			}
			return
		}
	}
	t.Fatal("never completed")
}
func TestClientHelloRecordsBounded(t *testing.T) {
	var a ClientHelloRecords
	if _, _, e := a.Add(make([]byte, 70000)); e == nil {
		t.Fatal("expected bound")
	}
	if len(a.records)+len(a.handshake) != 0 {
		t.Fatal("buffers not released")
	}
}
