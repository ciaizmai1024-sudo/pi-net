package linux

import (
	"encoding/binary"
	"net"
	"net/netip"

	"golang.org/x/sys/unix"
)

// TLSFrame is a client-to-server TCP segment observed at Ethernet level.
// Payload aliases the caller's frame and must not be retained after reuse.
type TLSFrame struct {
	Source, Destination         netip.Addr
	SourceMAC                   string
	SourcePort, DestinationPort uint16
	Sequence                    uint32
	SYN, FIN, RST               bool
	Payload                     []byte
}

// ParseTLSFrame accepts only the specified IP, MAC and destination port. It
// rejects IP fragments and IPv6 extension headers, rather than misparsing them.
func ParseTLSFrame(frame []byte, client netip.Addr, mac net.HardwareAddr, port uint16) (TLSFrame, bool) {
	var out TLSFrame
	if len(frame) < 14 || !client.IsValid() || len(mac) != 6 || port == 0 {
		return out, false
	}
	if string(frame[6:12]) != string(mac) {
		return out, false
	}
	out.SourceMAC = net.HardwareAddr(frame[6:12]).String()
	typ := binary.BigEndian.Uint16(frame[12:14])
	off := 14
	for depth := 0; typ == 0x8100 || typ == 0x88a8 || typ == 0x9100; depth++ {
		if depth >= 2 || len(frame) < off+4 {
			return TLSFrame{}, false
		}
		typ = binary.BigEndian.Uint16(frame[off+2 : off+4])
		off += 4
	}
	var tcp []byte
	switch typ {
	case unix.ETH_P_IP:
		if len(frame) < off+20 {
			return TLSFrame{}, false
		}
		ip := frame[off:]
		ihl := int(ip[0]&15) * 4
		total := int(binary.BigEndian.Uint16(ip[2:4]))
		if ip[0]>>4 != 4 || ihl < 20 || total < ihl+20 || total > len(ip) || ip[9] != 6 || binary.BigEndian.Uint16(ip[6:8])&0x3fff != 0 {
			return TLSFrame{}, false
		}
		out.Source = netip.AddrFrom4([4]byte(ip[12:16]))
		out.Destination = netip.AddrFrom4([4]byte(ip[16:20]))
		tcp = ip[ihl:total]
	case unix.ETH_P_IPV6:
		if len(frame) < off+60 {
			return TLSFrame{}, false
		}
		ip := frame[off:]
		plen := int(binary.BigEndian.Uint16(ip[4:6]))
		if ip[0]>>4 != 6 || ip[6] != 6 || plen < 20 || 40+plen > len(ip) {
			return TLSFrame{}, false
		}
		out.Source = netip.AddrFrom16([16]byte(ip[8:24]))
		out.Destination = netip.AddrFrom16([16]byte(ip[24:40]))
		tcp = ip[40 : 40+plen]
	default:
		return TLSFrame{}, false
	}
	if out.Source != client || len(tcp) < 20 {
		return TLSFrame{}, false
	}
	out.SourcePort = binary.BigEndian.Uint16(tcp[:2])
	out.DestinationPort = binary.BigEndian.Uint16(tcp[2:4])
	if out.SourcePort == 0 || out.DestinationPort != port {
		return TLSFrame{}, false
	}
	hdr := int(tcp[12]>>4) * 4
	if hdr < 20 || hdr > len(tcp) {
		return TLSFrame{}, false
	}
	out.Sequence = binary.BigEndian.Uint32(tcp[4:8])
	flags := tcp[13]
	out.SYN = flags&2 != 0
	out.FIN = flags&1 != 0
	out.RST = flags&4 != 0
	out.Payload = tcp[hdr:]
	return out, true
}
