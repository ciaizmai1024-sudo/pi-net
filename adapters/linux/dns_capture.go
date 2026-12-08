package linux

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/bpf"
	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/sys/unix"

	"pinet/internal/dns"
)

// DNSCapture observes only UDP/53 questions, retains bounded query metadata,
// and never stores raw packets. It requires CAP_NET_RAW and an explicitly
// selected interface. IPv4 and basic IPv6 are supported; VLAN and IPv6
// extension-header DNS are currently outside the capture filter.
type DNSCapture struct {
	ring      *dns.Ring
	Interface string
	mu        sync.RWMutex
	started   bool
	lastErr   error
}

func NewDNSCapture(iface string, capacity int) *DNSCapture {
	return &DNSCapture{ring: dns.NewRing(capacity), Interface: iface}
}
func (c *DNSCapture) Queries(ctx context.Context) ([]dns.Query, error) {
	c.mu.RLock()
	started, lastErr := c.started, c.lastErr
	c.mu.RUnlock()
	if lastErr != nil {
		return nil, lastErr
	}
	if !started {
		return nil, fmt.Errorf("DNS capture is not running")
	}
	return c.ring.Queries(ctx)
}

func (c *DNSCapture) Run(ctx context.Context) (returnErr error) {
	defer func() {
		c.mu.Lock()
		c.started = false
		if returnErr != nil {
			c.lastErr = returnErr
		}
		c.mu.Unlock()
	}()
	if c.Interface == "" {
		return fmt.Errorf("DNS capture interface is required")
	}
	iface, err := net.InterfaceByName(c.Interface)
	if err != nil {
		return fmt.Errorf("find capture interface: %w", err)
	}
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, int(htons(unix.ETH_P_ALL)))
	if err != nil {
		return fmt.Errorf("open packet socket (CAP_NET_RAW required): %w", err)
	}
	defer unix.Close(fd)
	if err := unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: htons(unix.ETH_P_ALL), Ifindex: iface.Index}); err != nil {
		return fmt.Errorf("bind packet socket: %w", err)
	}
	if err := attachDNSFilter(fd); err != nil {
		return fmt.Errorf("attach DNS packet filter: %w", err)
	}
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 1}); err != nil {
		return fmt.Errorf("set packet receive timeout: %w", err)
	}
	c.mu.Lock()
	c.started = true
	c.lastErr = nil
	c.mu.Unlock()
	packet := make([]byte, 65535)
	for {
		if err := ctx.Err(); err != nil {
			return nil
		}
		n, _, err := unix.Recvfrom(fd, packet, 0)
		if err != nil {
			if err == unix.EAGAIN || err == unix.EWOULDBLOCK || err == unix.EINTR {
				continue
			}
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("read packet socket: %w", err)
		}
		query, ok := ParseDNSQuery(packet[:n], time.Now().UTC())
		if ok {
			c.ring.Record(query)
		}
	}
}

func dnsFilterInstructions() []bpf.Instruction {
	return []bpf.Instruction{
		bpf.LoadAbsolute{Off: 12, Size: 2},
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: unix.ETH_P_IP, SkipTrue: 1},
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: unix.ETH_P_IPV6, SkipTrue: 5, SkipFalse: 9},
		bpf.LoadAbsolute{Off: 23, Size: 1},
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: unix.IPPROTO_UDP, SkipFalse: 7},
		bpf.LoadMemShift{Off: 14},
		bpf.LoadIndirect{Off: 16, Size: 2},
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: 53, SkipTrue: 5, SkipFalse: 4},
		bpf.LoadAbsolute{Off: 20, Size: 1},
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: unix.IPPROTO_UDP, SkipFalse: 2},
		bpf.LoadAbsolute{Off: 56, Size: 2},
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: 53, SkipTrue: 1},
		bpf.RetConstant{Val: 0},
		bpf.RetConstant{Val: 65535},
	}
}

func attachDNSFilter(fd int) error {
	raw, err := bpf.Assemble(dnsFilterInstructions())
	if err != nil {
		return err
	}
	filters := make([]unix.SockFilter, len(raw))
	for i, instruction := range raw {
		filters[i] = unix.SockFilter{Code: instruction.Op, Jt: instruction.Jt, Jf: instruction.Jf, K: instruction.K}
	}
	program := unix.SockFprog{Len: uint16(len(filters)), Filter: &filters[0]}
	return unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &program)
}
func htons(v uint16) uint16 { return v<<8 | v>>8 }

func dnsTypeName(qtype dnsmessage.Type) string {
	switch qtype {
	case dnsmessage.TypeA:
		return "A"
	case dnsmessage.TypeAAAA:
		return "AAAA"
	case dnsmessage.TypeCNAME:
		return "CNAME"
	case dnsmessage.TypeMX:
		return "MX"
	case dnsmessage.TypeTXT:
		return "TXT"
	case dnsmessage.TypeNS:
		return "NS"
	case dnsmessage.TypePTR:
		return "PTR"
	case dnsmessage.TypeSRV:
		return "SRV"
	case dnsmessage.TypeSOA:
		return "SOA"
	case dnsmessage.TypeOPT:
		return "OPT"
	default:
		return fmt.Sprintf("TYPE%d", qtype)
	}
}

func ParseDNSQuery(frame []byte, observed time.Time) (dns.Query, bool) {
	if len(frame) < 14 {
		return dns.Query{}, false
	}
	var mac [6]byte
	copy(mac[:], frame[6:12])
	clientMAC := net.HardwareAddr(mac[:]).String()
	etherType := binary.BigEndian.Uint16(frame[12:14])
	offset := 14
	for etherType == 0x8100 || etherType == 0x88a8 || etherType == 0x9100 {
		if len(frame) < offset+4 {
			return dns.Query{}, false
		}
		etherType = binary.BigEndian.Uint16(frame[offset+2 : offset+4])
		offset += 4
	}
	var src, dst netip.Addr
	var udp []byte
	switch etherType {
	case unix.ETH_P_IP:
		if len(frame) < offset+20 {
			return dns.Query{}, false
		}
		ip := frame[offset:]
		ihl := int(ip[0]&15) * 4
		if ihl < 20 || len(ip) < ihl || ip[9] != unix.IPPROTO_UDP {
			return dns.Query{}, false
		}
		fragments := binary.BigEndian.Uint16(ip[6:8])
		if fragments&0x1fff != 0 {
			return dns.Query{}, false
		}
		total := int(binary.BigEndian.Uint16(ip[2:4]))
		if total < ihl+8 || len(ip) < total {
			return dns.Query{}, false
		}
		src = netip.AddrFrom4([4]byte(ip[12:16]))
		dst = netip.AddrFrom4([4]byte(ip[16:20]))
		udp = ip[ihl:total]
	case unix.ETH_P_IPV6:
		if len(frame) < offset+48 {
			return dns.Query{}, false
		}
		ip := frame[offset:]
		if ip[6] != unix.IPPROTO_UDP {
			return dns.Query{}, false
		}
		payload := int(binary.BigEndian.Uint16(ip[4:6]))
		if payload < 8 || len(ip) < 40+payload {
			return dns.Query{}, false
		}
		var s, d [16]byte
		copy(s[:], ip[8:24])
		copy(d[:], ip[24:40])
		src = netip.AddrFrom16(s)
		dst = netip.AddrFrom16(d)
		udp = ip[40 : 40+payload]
	default:
		return dns.Query{}, false
	}
	if len(udp) < 8 || binary.BigEndian.Uint16(udp[2:4]) != 53 {
		return dns.Query{}, false
	}
	length := int(binary.BigEndian.Uint16(udp[4:6]))
	if length < 8+12 || len(udp) < length {
		return dns.Query{}, false
	}
	message := udp[8:length]
	var parser dnsmessage.Parser
	header, err := parser.Start(message)
	if err != nil || header.Response || header.OpCode != 0 {
		return dns.Query{}, false
	}
	question, err := parser.Question()
	if err != nil {
		return dns.Query{}, false
	}
	name := strings.TrimSuffix(strings.ToLower(question.Name.String()), ".")
	if name == "" || len(name) > 253 {
		return dns.Query{}, false
	}
	return dns.Query{Timestamp: observed, ClientMAC: clientMAC, ClientIP: src.String(), ResolverIP: dst.String(), Domain: name, Type: dnsTypeName(question.Type)}, true
}
