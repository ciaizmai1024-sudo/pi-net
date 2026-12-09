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
func (c *DNSCapture) DomainFor(clientIP, destinationIP string, now time.Time) (string, bool) {
	if !c.Available() {
		return "", false
	}
	return c.ring.DomainFor(clientIP, destinationIP, now)
}

func (c *DNSCapture) Available() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.started && c.lastErr == nil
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
		message, ok := ParseDNSMessage(packet[:n], time.Now().UTC())
		if !ok {
			continue
		}
		if !message.Response {
			c.ring.Record(message.Query)
		} else {
			c.ring.RecordResponse(message.Query.ID, message.Query.ClientIP, message.Query.ClientPort, message.Query.ResolverIP, message.RCode, message.Answers, message.ResolvedIPs, message.Query.Timestamp)
		}
	}
}

func dnsFilterInstructions() []bpf.Instruction {
	return []bpf.Instruction{
		bpf.LoadAbsolute{Off: 12, Size: 2},
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: unix.ETH_P_IP, SkipTrue: 1},
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: unix.ETH_P_IPV6, SkipTrue: 7, SkipFalse: 13},
		bpf.LoadAbsolute{Off: 23, Size: 1},
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: unix.IPPROTO_UDP, SkipFalse: 11},
		bpf.LoadMemShift{Off: 14},
		bpf.LoadIndirect{Off: 14, Size: 2},
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: 53, SkipTrue: 9},
		bpf.LoadIndirect{Off: 16, Size: 2},
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: 53, SkipTrue: 7, SkipFalse: 6},
		bpf.LoadAbsolute{Off: 20, Size: 1},
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: unix.IPPROTO_UDP, SkipFalse: 4},
		bpf.LoadAbsolute{Off: 54, Size: 2},
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: 53, SkipTrue: 3},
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

func dnsResponseCode(code dnsmessage.RCode) string {
	switch code {
	case dnsmessage.RCodeSuccess:
		return "NOERROR"
	case dnsmessage.RCodeFormatError:
		return "FORMERR"
	case dnsmessage.RCodeServerFailure:
		return "SERVFAIL"
	case dnsmessage.RCodeNameError:
		return "NXDOMAIN"
	case dnsmessage.RCodeNotImplemented:
		return "NOTIMP"
	case dnsmessage.RCodeRefused:
		return "REFUSED"
	default:
		return fmt.Sprintf("RCODE%d", code)
	}
}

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

type DNSMessage struct {
	Query       dns.Query
	Response    bool
	RCode       string
	Answers     int
	ResolvedIPs []dns.AnswerIP
}

func parseDNSAnswerIPs(parser *dnsmessage.Parser, isResponse bool, questionCount uint16) []dns.AnswerIP {
	if !isResponse || questionCount != 1 {
		return nil
	}
	records := make([]dns.AnswerIP, 0)
	var cnameTTL uint32
	hasCNAME := false
	for i := 0; i < 64; i++ {
		record, err := parser.Answer()
		if err != nil {
			break
		}
		switch body := record.Body.(type) {
		case *dnsmessage.CNAMEResource:
			if !hasCNAME || record.Header.TTL < cnameTTL {
				cnameTTL = record.Header.TTL
			}
			hasCNAME = true
		case *dnsmessage.AResource:
			addr := netip.AddrFrom4(body.A)
			if !addr.IsUnspecified() && !addr.IsMulticast() {
				records = append(records, dns.AnswerIP{IP: addr.String(), TTL: record.Header.TTL})
			}
		case *dnsmessage.AAAAResource:
			addr := netip.AddrFrom16(body.AAAA)
			if !addr.IsUnspecified() && !addr.IsMulticast() {
				records = append(records, dns.AnswerIP{IP: addr.String(), TTL: record.Header.TTL})
			}
		}
	}
	if hasCNAME {
		for i := range records {
			if records[i].TTL > cnameTTL {
				records[i].TTL = cnameTTL
			}
		}
	}
	return records
}

func ParseDNSQuery(frame []byte, observed time.Time) (dns.Query, bool) {
	message, ok := ParseDNSMessage(frame, observed)
	if !ok || message.Response {
		return dns.Query{}, false
	}
	return message.Query, true
}

func ParseDNSMessage(frame []byte, observed time.Time) (DNSMessage, bool) {
	if len(frame) < 14 {
		return DNSMessage{}, false
	}
	ethernetSource := net.HardwareAddr(frame[6:12]).String()
	ethernetDestination := net.HardwareAddr(frame[:6]).String()
	etherType := binary.BigEndian.Uint16(frame[12:14])
	offset := 14
	for etherType == 0x8100 || etherType == 0x88a8 || etherType == 0x9100 {
		if len(frame) < offset+4 {
			return DNSMessage{}, false
		}
		etherType = binary.BigEndian.Uint16(frame[offset+2 : offset+4])
		offset += 4
	}
	var src, dst netip.Addr
	var udp []byte
	switch etherType {
	case unix.ETH_P_IP:
		if len(frame) < offset+20 {
			return DNSMessage{}, false
		}
		ip := frame[offset:]
		ihl := int(ip[0]&15) * 4
		if ihl < 20 || len(ip) < ihl || ip[9] != unix.IPPROTO_UDP {
			return DNSMessage{}, false
		}
		if binary.BigEndian.Uint16(ip[6:8])&0x1fff != 0 {
			return DNSMessage{}, false
		}
		total := int(binary.BigEndian.Uint16(ip[2:4]))
		if total < ihl+8 || len(ip) < total {
			return DNSMessage{}, false
		}
		src = netip.AddrFrom4([4]byte(ip[12:16]))
		dst = netip.AddrFrom4([4]byte(ip[16:20]))
		udp = ip[ihl:total]
	case unix.ETH_P_IPV6:
		if len(frame) < offset+48 {
			return DNSMessage{}, false
		}
		ip := frame[offset:]
		if ip[6] != unix.IPPROTO_UDP {
			return DNSMessage{}, false
		}
		payload := int(binary.BigEndian.Uint16(ip[4:6]))
		if payload < 8 || len(ip) < 40+payload {
			return DNSMessage{}, false
		}
		var s, d [16]byte
		copy(s[:], ip[8:24])
		copy(d[:], ip[24:40])
		src = netip.AddrFrom16(s)
		dst = netip.AddrFrom16(d)
		udp = ip[40 : 40+payload]
	default:
		return DNSMessage{}, false
	}
	if len(udp) < 8 {
		return DNSMessage{}, false
	}
	srcPort, dstPort := binary.BigEndian.Uint16(udp[:2]), binary.BigEndian.Uint16(udp[2:4])
	isResponse := srcPort == 53 && dstPort != 53
	if !isResponse && dstPort != 53 {
		return DNSMessage{}, false
	}
	length := int(binary.BigEndian.Uint16(udp[4:6]))
	if length < 20 || len(udp) < length {
		return DNSMessage{}, false
	}
	packet := udp[8:length]
	var parser dnsmessage.Parser
	header, err := parser.Start(packet)
	if err != nil || header.OpCode != 0 || header.Response != isResponse {
		return DNSMessage{}, false
	}
	questionCount := binary.BigEndian.Uint16(packet[4:6])
	name := ""
	qtype := ""
	if questionCount > 0 {
		question, err := parser.Question()
		if err != nil {
			return DNSMessage{}, false
		}
		name = strings.TrimSuffix(strings.ToLower(question.Name.String()), ".")
		qtype = dnsTypeName(question.Type)
	} else if !isResponse {
		return DNSMessage{}, false
	}
	if len(name) > 253 {
		return DNSMessage{}, false
	}
	if isResponse {
		_ = parser.SkipAllQuestions()
	}
	clientIP, resolverIP := src.String(), dst.String()
	clientPort := srcPort
	clientMAC := ethernetSource
	if isResponse {
		clientIP, resolverIP = dst.String(), src.String()
		clientPort = dstPort
		clientMAC = ethernetDestination
	}
	query := dns.Query{Timestamp: observed, ClientMAC: clientMAC, ClientIP: clientIP, ResolverIP: resolverIP, Domain: name, Type: qtype, ID: header.ID, ClientPort: clientPort}
	resolved := parseDNSAnswerIPs(&parser, isResponse, questionCount)
	return DNSMessage{Query: query, Response: isResponse, RCode: dnsResponseCode(header.RCode), Answers: int(binary.BigEndian.Uint16(packet[6:8])), ResolvedIPs: resolved}, true
}
