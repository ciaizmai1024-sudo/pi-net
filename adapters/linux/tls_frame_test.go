package linux

import (
	"encoding/binary"
	"net"
	"net/netip"
	"testing"
)

func TestParseTLSFrameIPv4VLAN(t *testing.T) {
	mac, _ := net.ParseMAC("02:00:00:00:00:01")
	f := make([]byte, 14+4+20+20+3)
	copy(f[6:12], mac)
	binary.BigEndian.PutUint16(f[12:14], 0x8100)
	binary.BigEndian.PutUint16(f[16:18], 0x0800)
	ip := f[18:]
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], 43)
	ip[9] = 6
	copy(ip[12:16], []byte{192, 0, 2, 1})
	copy(ip[16:20], []byte{192, 0, 2, 2})
	tcp := ip[20:]
	binary.BigEndian.PutUint16(tcp[:2], 50000)
	binary.BigEndian.PutUint16(tcp[2:4], 443)
	binary.BigEndian.PutUint32(tcp[4:8], 123)
	tcp[12] = 0x50
	tcp[13] = 2
	copy(tcp[20:], []byte{1, 2, 3})
	got, ok := ParseTLSFrame(f, netip.MustParseAddr("192.0.2.1"), mac, 443)
	if !ok || got.SourceMAC != mac.String() || got.Sequence != 123 || !got.SYN || len(got.Payload) != 3 {
		t.Fatalf("%+v %v", got, ok)
	}
	ip[6] = 0x20
	if _, ok = ParseTLSFrame(f, netip.MustParseAddr("192.0.2.1"), mac, 443); ok {
		t.Fatal("fragment accepted")
	}
}
func FuzzTLSFrame(f *testing.F) {
	f.Add([]byte{0})
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _ = ParseTLSFrame(b, netip.MustParseAddr("192.0.2.1"), net.HardwareAddr{2, 0, 0, 0, 0, 1}, 443)
	})
}
