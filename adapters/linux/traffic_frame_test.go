package linux

import (
	"encoding/binary"
	"net"
	"net/netip"
	"testing"
)

func TestTrafficFrameBidirectional(t *testing.T) {
	mac, _ := net.ParseMAC("02:00:00:00:00:02")
	f := make([]byte, 14+20+20)
	copy(f[6:12], mac)
	binary.BigEndian.PutUint16(f[12:14], 0x800)
	ip := f[14:]
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], 40)
	ip[9] = 6
	copy(ip[12:16], []byte{192, 0, 2, 1})
	copy(ip[16:20], []byte{192, 0, 2, 2})
	tcp := ip[20:]
	binary.BigEndian.PutUint16(tcp, 1234)
	binary.BigEndian.PutUint16(tcp[2:], 443)
	tcp[12] = 0x50
	client := netip.MustParseAddr("192.0.2.1")
	p, ok := ParseTrafficPacket(f, client, mac)
	if !ok || !p.Upload || p.IPBytes != 40 || p.ClientPort != 1234 || p.RemotePort != 443 {
		t.Fatalf("%+v %v", p, ok)
	}
	copy(f[:6], mac)
	copy(f[6:12], []byte{2, 0, 0, 0, 0, 3})
	copy(ip[12:16], []byte{192, 0, 2, 2})
	copy(ip[16:20], []byte{192, 0, 2, 1})
	binary.BigEndian.PutUint16(tcp, 443)
	binary.BigEndian.PutUint16(tcp[2:], 1234)
	p, ok = ParseTrafficPacket(f, client, mac)
	if !ok || p.Upload || p.IPBytes != 40 || p.ClientPort != 1234 {
		t.Fatalf("%+v %v", p, ok)
	}
	ip[6] = 0x20
	if _, ok = ParseTrafficPacket(f, client, mac); ok {
		t.Fatal("fragment accepted")
	}
}
func TestTrafficFrameIPv6UDP(t *testing.T) {
	client := netip.MustParseAddr("2001:db8::1")
	remote := netip.MustParseAddr("2001:db8::2")
	mac := net.HardwareAddr{2, 0, 0, 0, 0, 1}
	f := make([]byte, 14+40+8)
	copy(f[6:12], mac)
	binary.BigEndian.PutUint16(f[12:14], 0x86dd)
	ip := f[14:]
	ip[0] = 0x60
	binary.BigEndian.PutUint16(ip[4:6], 8)
	ip[6] = 17
	src, dst := client.As16(), remote.As16()
	copy(ip[8:24], src[:])
	copy(ip[24:40], dst[:])
	udp := ip[40:]
	binary.BigEndian.PutUint16(udp[:2], 1234)
	binary.BigEndian.PutUint16(udp[2:4], 443)
	binary.BigEndian.PutUint16(udp[4:6], 8)
	p, ok := ParseTrafficPacket(f, client, mac)
	if !ok || !p.Upload || p.IPBytes != 48 || p.Protocol != 17 || p.RemoteIP != remote {
		t.Fatalf("%+v %v", p, ok)
	}
	ip[6] = 0
	if _, ok = ParseTrafficPacket(f, client, mac); ok {
		t.Fatal("IPv6 extension header accepted")
	}
}
func FuzzParseTrafficPacket(f *testing.F) {
	f.Add([]byte{0})
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _ = ParseTrafficPacket(b, netip.MustParseAddr("192.0.2.1"), net.HardwareAddr{2, 0, 0, 0, 0, 1})
	})
}
