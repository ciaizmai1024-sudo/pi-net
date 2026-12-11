package linux

import (
	"encoding/binary"
	"net"
	"net/netip"
)

// TrafficPacket contains metadata only, never packet payload. IPBytes include
// IP and transport headers, exclude Ethernet, and include retransmissions.
type TrafficPacket struct {
	ClientIP, RemoteIP     netip.Addr
	ClientPort, RemotePort uint16
	Protocol               uint8
	Upload                 bool
	IPBytes                uint32
}

// ParseTrafficPacket accepts a single Ethernet observation point. IPv4
// fragments and IPv6 extension headers are explicitly unsupported. Both IP
// address and Ethernet address must match on the client's side.
func ParseTrafficPacket(frame []byte, client netip.Addr, mac net.HardwareAddr) (TrafficPacket, bool) {
	return parseTrafficPacket(frame, client, mac, false)
}

// ParseTrafficWithIPv6MAC permits IPv6 unicast address discovery by an exact
// observed client Ethernet MAC, while retaining explicit IPv4 matching. This
// indicates link-layer observation, not authenticated device identity.
func ParseTrafficWithIPv6MAC(frame []byte, clientIPv4 netip.Addr, mac net.HardwareAddr) (TrafficPacket, bool) {
	if !clientIPv4.Is4() {
		return TrafficPacket{}, false
	}
	return parseTrafficPacket(frame, clientIPv4, mac, true)
}

func parseTrafficPacket(frame []byte, client netip.Addr, mac net.HardwareAddr, discoverIPv6 bool) (TrafficPacket, bool) {
	var out TrafficPacket
	if len(frame) < 14 || !client.IsValid() || len(mac) != 6 {
		return out, false
	}
	typ := binary.BigEndian.Uint16(frame[12:14])
	off := 14
	for depth := 0; typ == 0x8100 || typ == 0x88a8 || typ == 0x9100; depth++ {
		if depth >= 2 || len(frame) < off+4 {
			return out, false
		}
		typ = binary.BigEndian.Uint16(frame[off+2 : off+4])
		off += 4
	}
	var src, dst netip.Addr
	var proto byte
	var transport []byte
	switch typ {
	case 0x0800:
		if len(frame) < off+20 {
			return out, false
		}
		ip := frame[off:]
		ihl := int(ip[0]&15) * 4
		length := int(binary.BigEndian.Uint16(ip[2:4]))
		if ip[0]>>4 != 4 || ihl < 20 || length < ihl+8 || length > len(ip) || binary.BigEndian.Uint16(ip[6:8])&0x3fff != 0 {
			return out, false
		}
		src = netip.AddrFrom4([4]byte(ip[12:16]))
		dst = netip.AddrFrom4([4]byte(ip[16:20]))
		proto = ip[9]
		transport = ip[ihl:length]
		out.IPBytes = uint32(length)
	case 0x86dd:
		if len(frame) < off+48 {
			return out, false
		}
		ip := frame[off:]
		length := int(binary.BigEndian.Uint16(ip[4:6]))
		if ip[0]>>4 != 6 || length < 8 || 40+length > len(ip) {
			return out, false
		}
		src = netip.AddrFrom16([16]byte(ip[8:24]))
		dst = netip.AddrFrom16([16]byte(ip[24:40]))
		proto = ip[6]
		transport = ip[40 : 40+length]
		out.IPBytes = uint32(40 + length)
	default:
		return out, false
	}
	if proto != 6 && proto != 17 {
		return TrafficPacket{}, false
	}
	if proto == 6 && (len(transport) < 20 || int(transport[12]>>4)*4 < 20 || int(transport[12]>>4)*4 > len(transport)) {
		return TrafficPacket{}, false
	}
	if proto == 17 && (int(binary.BigEndian.Uint16(transport[4:6])) < 8 || int(binary.BigEndian.Uint16(transport[4:6])) > len(transport)) {
		return TrafficPacket{}, false
	}
	sp, dp := binary.BigEndian.Uint16(transport[:2]), binary.BigEndian.Uint16(transport[2:4])
	if sp == 0 || dp == 0 {
		return TrafficPacket{}, false
	}
	// Group-addressed and unspecified IP packets cannot identify a client's
	// unicast transport flow, even when their Ethernet source MAC matches.
	if src.IsUnspecified() || dst.IsUnspecified() || src.IsMulticast() || dst.IsMulticast() || src == dst {
		return TrafficPacket{}, false
	}
	matchSource := src == client || (discoverIPv6 && src.Is6())
	matchDestination := dst == client || (discoverIPv6 && dst.Is6())
	if matchSource && string(frame[6:12]) == string(mac) && frame[0]&1 == 0 {
		out.ClientIP = src
		out.RemoteIP = dst
		out.ClientPort = sp
		out.RemotePort = dp
		out.Upload = true
	} else if matchDestination && string(frame[:6]) == string(mac) && frame[6]&1 == 0 {
		out.ClientIP = dst
		out.RemoteIP = src
		out.ClientPort = dp
		out.RemotePort = sp
	} else {
		return TrafficPacket{}, false
	}
	out.Protocol = proto
	return out, true
}
