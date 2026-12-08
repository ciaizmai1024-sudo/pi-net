package linux

import (
	"encoding/binary"
	"net"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/net/bpf"
	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/sys/unix"
)

func makeDNSFrame(t *testing.T, ipv6 bool, response bool, destinationPort uint16) []byte {
	t.Helper()
	name, err := dnsmessage.NewName("example.org.")
	if err != nil {
		t.Fatal(err)
	}
	builder := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 42, Response: response, RecursionDesired: true})
	if err := builder.StartQuestions(); err != nil {
		t.Fatal(err)
	}
	if err := builder.Question(dnsmessage.Question{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}); err != nil {
		t.Fatal(err)
	}
	payload, err := builder.Finish()
	if err != nil {
		t.Fatal(err)
	}
	frame := make([]byte, 14)
	copy(frame[0:6], []byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff})
	copy(frame[6:12], []byte{0x02, 0x11, 0x22, 0x33, 0x44, 0x55})
	if !ipv6 {
		frame[12] = 0x08
		frame[13] = 0x00
		ip := make([]byte, 20)
		ip[0] = 0x45
		binary.BigEndian.PutUint16(ip[2:4], uint16(20+8+len(payload)))
		ip[8] = 64
		ip[9] = unix.IPPROTO_UDP
		copy(ip[12:16], net.ParseIP("100.64.66.20").To4())
		copy(ip[16:20], net.ParseIP("100.64.66.1").To4())
		udp := make([]byte, 8)
		binary.BigEndian.PutUint16(udp[0:2], 53000)
		binary.BigEndian.PutUint16(udp[2:4], destinationPort)
		binary.BigEndian.PutUint16(udp[4:6], uint16(8+len(payload)))
		return append(append(append(frame, ip...), udp...), payload...)
	}
	frame[12] = 0x86
	frame[13] = 0xdd
	ip := make([]byte, 40)
	ip[0] = 0x60
	binary.BigEndian.PutUint16(ip[4:6], uint16(8+len(payload)))
	ip[6] = unix.IPPROTO_UDP
	ip[7] = 64
	src := netip.MustParseAddr("fd00::20").As16()
	dst := netip.MustParseAddr("fd00::1").As16()
	copy(ip[8:24], src[:])
	copy(ip[24:40], dst[:])
	udp := make([]byte, 8)
	binary.BigEndian.PutUint16(udp[0:2], 53000)
	binary.BigEndian.PutUint16(udp[2:4], destinationPort)
	binary.BigEndian.PutUint16(udp[4:6], uint16(8+len(payload)))
	return append(append(append(frame, ip...), udp...), payload...)
}

func TestDNSCaptureReportsNotRunning(t *testing.T) {
	capture := NewDNSCapture("wlan0", 10)
	if _, err := capture.Queries(t.Context()); err == nil {
		t.Fatal("capture should not report an empty healthy stream before start")
	}
}

func TestParseDNSQueryIPv4(t *testing.T) {
	now := time.Now().UTC()
	query, ok := ParseDNSQuery(makeDNSFrame(t, false, false, 53), now)
	if !ok || query.Domain != "example.org" || query.Type != "A" || query.ClientIP != "100.64.66.20" || query.ResolverIP != "100.64.66.1" || query.ClientMAC != "02:11:22:33:44:55" || !query.Timestamp.Equal(now) {
		t.Fatalf("%+v ok=%v", query, ok)
	}
}
func TestParseDNSQueryIPv6(t *testing.T) {
	query, ok := ParseDNSQuery(makeDNSFrame(t, true, false, 53), time.Now())
	if !ok || query.ClientIP != "fd00::20" || query.Domain != "example.org" {
		t.Fatalf("%+v %v", query, ok)
	}
}
func TestParseDNSQueryRejectsResponsesAndNonDNS(t *testing.T) {
	for _, frame := range [][]byte{makeDNSFrame(t, false, true, 53), makeDNSFrame(t, false, false, 443), []byte{1, 2, 3}} {
		if _, ok := ParseDNSQuery(frame, time.Now()); ok {
			t.Fatal("accepted non-query packet")
		}
	}
}
func TestDNSCaptureBPF(t *testing.T) {
	vm, err := bpf.NewVM(dnsFilterInstructions())
	if err != nil {
		t.Fatal(err)
	}
	accepted, err := vm.Run(makeDNSFrame(t, false, false, 53))
	if err != nil || accepted == 0 {
		t.Fatalf("DNS rejected: %d %v", accepted, err)
	}
	rejected, err := vm.Run(makeDNSFrame(t, false, false, 443))
	if err != nil || rejected != 0 {
		t.Fatalf("non-DNS accepted: %d %v", rejected, err)
	}
	accepted, err = vm.Run(makeDNSFrame(t, true, false, 53))
	if err != nil || accepted == 0 {
		t.Fatalf("IPv6 DNS rejected: %d %v", accepted, err)
	}
	v4Options := makeDNSFrame(t, false, false, 53)
	v4Options = append(v4Options[:34], append([]byte{1, 1, 1, 1}, v4Options[34:]...)...)
	v4Options[14] = 0x46
	binary.BigEndian.PutUint16(v4Options[16:18], binary.BigEndian.Uint16(v4Options[16:18])+4)
	accepted, err = vm.Run(v4Options)
	if err != nil || accepted == 0 {
		t.Fatalf("IPv4 options DNS rejected: %d %v", accepted, err)
	}
}
