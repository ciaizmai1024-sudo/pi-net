package linux

import (
	"encoding/binary"
	"net"
	"net/netip"
)

// HTTPFrame is one observed TCP segment plus its payload, which aliases the
// caller's frame buffer and must not be retained after the call returns. The
// Ethernet address is validated against the configured client NIC but is not
// copied: the caller already holds the configured client MAC, and copying a
// string per observed segment costs an allocation in the receive path.
type HTTPFrame struct {
	ClientIP, ServerIP     netip.Addr
	ClientPort, ServerPort uint16
	FromClient             bool
	Sequence               uint32
	SYN, ACK, FIN, RST     bool
	Payload                []byte
}

// ParseHTTPFrame parses Ethernet II (up to two VLAN tags), IPv4 or IPv6 and
// TCP, then normalises the segment to the configured client. IPv4 fragments,
// IPv6 extension headers, non-TCP, zero/unspecified/multicast endpoints and
// inconsistent Ethernet addressing are rejected rather than guessed. The caller
// must still confirm the TCP handshake; a segment alone does not prove which
// endpoint initiated the connection.
func ParseHTTPFrame(frame []byte, clientIPv4, clientIPv6 netip.Addr, mac net.HardwareAddr) (HTTPFrame, bool) {
	var out HTTPFrame
	if len(frame) < 14 || len(mac) != 6 {
		return out, false
	}
	if !clientIPv4.IsValid() && !clientIPv6.IsValid() {
		return out, false
	}
	typ := binary.BigEndian.Uint16(frame[12:14])
	off := 14
	for depth := 0; typ == 0x8100 || typ == 0x88a8 || typ == 0x9100; depth++ {
		if depth >= 2 || len(frame) < off+4 {
			return HTTPFrame{}, false
		}
		typ = binary.BigEndian.Uint16(frame[off+2 : off+4])
		off += 4
	}
	var src, dst netip.Addr
	var transport []byte
	switch typ {
	case 0x0800:
		if len(frame) < off+20 {
			return HTTPFrame{}, false
		}
		ip := frame[off:]
		ihl := int(ip[0]&15) * 4
		total := int(binary.BigEndian.Uint16(ip[2:4]))
		if ip[0]>>4 != 4 || ihl < 20 || total < ihl+20 || total > len(ip) || ip[9] != 6 || binary.BigEndian.Uint16(ip[6:8])&0x3fff != 0 {
			return HTTPFrame{}, false
		}
		src = netip.AddrFrom4([4]byte(ip[12:16]))
		dst = netip.AddrFrom4([4]byte(ip[16:20]))
		transport = ip[ihl:total]
	case 0x86dd:
		if len(frame) < off+60 {
			return HTTPFrame{}, false
		}
		ip := frame[off:]
		plen := int(binary.BigEndian.Uint16(ip[4:6]))
		if ip[0]>>4 != 6 || ip[6] != 6 || plen < 20 || 40+plen > len(ip) {
			return HTTPFrame{}, false
		}
		src = netip.AddrFrom16([16]byte(ip[8:24]))
		dst = netip.AddrFrom16([16]byte(ip[24:40]))
		transport = ip[40 : 40+plen]
	default:
		return HTTPFrame{}, false
	}
	if len(transport) < 20 {
		return HTTPFrame{}, false
	}
	hdr := int(transport[12]>>4) * 4
	if hdr < 20 || hdr > len(transport) {
		return HTTPFrame{}, false
	}
	sp, dp := binary.BigEndian.Uint16(transport[:2]), binary.BigEndian.Uint16(transport[2:4])
	if sp == 0 || dp == 0 || src == dst || src.IsUnspecified() || dst.IsUnspecified() || src.IsMulticast() || dst.IsMulticast() {
		return HTTPFrame{}, false
	}
	if src.Is4() != dst.Is4() {
		return HTTPFrame{}, false
	}
	match := func(a netip.Addr) bool {
		return (clientIPv4.IsValid() && a == clientIPv4) || (clientIPv6.IsValid() && a == clientIPv6)
	}
	flags := transport[13]
	set := func(f HTTPFrame) HTTPFrame {
		f.Sequence = binary.BigEndian.Uint32(transport[4:8])
		f.SYN = flags&2 != 0
		f.ACK = flags&16 != 0
		f.FIN = flags&1 != 0
		f.RST = flags&4 != 0
		f.Payload = transport[hdr:]
		return f
	}
	// The observed Ethernet address must belong to the client's NIC for the
	// client-sourced direction, and to the peer NIC for the return direction;
	// this is link-layer observation, not authenticated device identity.
	if match(src) && string(frame[6:12]) == string(mac) && frame[0]&1 == 0 {
		out = set(HTTPFrame{ClientIP: src, ServerIP: dst, ClientPort: sp, ServerPort: dp, FromClient: true})
	} else if match(dst) && string(frame[:6]) == string(mac) && frame[6]&1 == 0 {
		out = set(HTTPFrame{ClientIP: dst, ServerIP: src, ClientPort: dp, ServerPort: sp})
	} else {
		return HTTPFrame{}, false
	}
	if !out.SYN && !out.ACK && !out.FIN && !out.RST {
		return HTTPFrame{}, false
	}
	return out, true
}
