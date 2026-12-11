package linux

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

func httpTestFrame(dstMAC, srcMAC []byte, srcIP, dstIP string, sp, dp uint16, flags byte, seq uint32, payload string) []byte {
	f := make([]byte, 14+20+20+len(payload))
	copy(f[:6], dstMAC)
	copy(f[6:12], srcMAC)
	binary.BigEndian.PutUint16(f[12:14], 0x0800)
	ip := f[14:]
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(20+20+len(payload)))
	ip[8] = 64
	ip[9] = 6
	copy(ip[12:16], netip.MustParseAddr(srcIP).AsSlice())
	copy(ip[16:20], netip.MustParseAddr(dstIP).AsSlice())
	tcp := ip[20:]
	binary.BigEndian.PutUint16(tcp[:2], sp)
	binary.BigEndian.PutUint16(tcp[2:4], dp)
	binary.BigEndian.PutUint32(tcp[4:8], seq)
	tcp[12] = 5 << 4
	tcp[13] = flags
	copy(tcp[20:], payload)
	return f
}

func TestParseHTTPFrameBidirectionalAndMAC(t *testing.T) {
	client := netip.MustParseAddr("10.77.0.2")
	clientMAC := []byte{2, 0, 0, 0, 0, 2}
	up := httpTestFrame([]byte{2, 0, 0, 0, 0, 9}, clientMAC, "10.77.0.2", "10.77.0.9", 5555, 80, 0x10, 100, "GET / HTTP/1.1\r\n")
	f, ok := ParseHTTPFrame(up, client, netip.Addr{}, clientMAC)
	if !ok || !f.FromClient || f.SYN || !f.ACK || f.ClientPort != 5555 || f.ServerPort != 80 || string(f.Payload) != "GET / HTTP/1.1\r\n" || f.ClientMAC != "02:00:00:00:00:02" {
		t.Fatalf("%+v %v", f, ok)
	}
	down := httpTestFrame(clientMAC, []byte{2, 0, 0, 0, 0, 9}, "10.77.0.9", "10.77.0.2", 80, 5555, 0x10, 500, "HTTP/1.1 200 OK\r\n")
	f, ok = ParseHTTPFrame(down, client, netip.Addr{}, clientMAC)
	if !ok || f.FromClient || f.ClientPort != 5555 || f.ServerPort != 80 || f.Sequence != 500 {
		t.Fatalf("%+v %v", f, ok)
	}
	// A spoofed Ethernet source must not be treated as the client direction.
	spoof := append([]byte(nil), up...)
	copy(spoof[6:12], []byte{2, 0, 0, 0, 0, 8})
	if _, ok = ParseHTTPFrame(spoof, client, netip.Addr{}, clientMAC); ok {
		t.Fatal("spoofed MAC accepted")
	}
	frag := append([]byte(nil), up...)
	binary.BigEndian.PutUint16(frag[14+6:14+8], 1)
	if _, ok = ParseHTTPFrame(frag, client, netip.Addr{}, clientMAC); ok {
		t.Fatal("fragment accepted")
	}
}

func TestParseHTTPFrameIPv6(t *testing.T) {
	client6 := netip.MustParseAddr("2001:db8:77::2")
	mac := []byte{2, 0, 0, 0, 0, 2}
	payload := "GET / HTTP/1.1\r\n"
	f := make([]byte, 14+40+20+len(payload))
	copy(f[:6], []byte{2, 0, 0, 0, 0, 9})
	copy(f[6:12], mac)
	copy(f[12:14], []byte{0x86, 0xdd})
	ip := f[14:]
	ip[0] = 6 << 4
	binary.BigEndian.PutUint16(ip[4:6], uint16(20+len(payload)))
	ip[6] = 6
	copy(ip[8:24], client6.AsSlice())
	copy(ip[24:40], netip.MustParseAddr("2001:db8:77::9").AsSlice())
	tcp := ip[40:]
	binary.BigEndian.PutUint16(tcp[:2], 5555)
	binary.BigEndian.PutUint16(tcp[2:4], 8080)
	binary.BigEndian.PutUint32(tcp[4:8], 7)
	tcp[12] = 5 << 4
	tcp[13] = 0x10
	copy(tcp[20:], payload)
	out, ok := ParseHTTPFrame(f, netip.Addr{}, client6, mac)
	if !ok || !out.FromClient || !out.ClientIP.Is6() || out.ServerPort != 8080 {
		t.Fatalf("%+v %v", out, ok)
	}
}

func TestHTTPCaptureValidateNoDefaultKey(t *testing.T) {
	c := &HTTPCapture{Interface: "veth0", ClientIPv4: netip.MustParseAddr("10.77.0.2"), ClientMAC: []byte{2, 0, 0, 0, 0, 2}, Ports: []uint16{80}, MaxFlows: 16, WindowBytes: 4096, HistoryBytes: 1024, MaxBufferBytes: 1 << 20, IdleTimeout: 30e9}
	if err := c.Validate(); err == nil {
		t.Fatal("missing HMAC key accepted")
	}
	c.Key = make([]byte, 32)
	c.Ports = nil
	if err := c.Validate(); err == nil {
		t.Fatal("missing port accepted")
	}
	c.Ports = []uint16{80}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if err := (&HTTPCapture{Interface: "wlan0"}).Validate(); err == nil {
		t.Fatal("no explicit client accepted")
	}
}

func TestHTTPPayloadKindDoesNotDecryptTLS(t *testing.T) {
	if got := httpPayloadKind([]byte{0x16, 3, 1}); got != "tls" {
		t.Fatalf("%s", got)
	}
	if got := httpPayloadKind([]byte("GET /x HTTP/1.1\r\n")); got != "http" {
		t.Fatalf("%s", got)
	}
	if got := httpPayloadKind([]byte{0, 1, 2}); got != "non_http" {
		t.Fatalf("%s", got)
	}
	if got := httpPayloadKind(nil); got != "unknown" {
		t.Fatalf("%s", got)
	}
}
