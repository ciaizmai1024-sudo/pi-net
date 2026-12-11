package linux

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
	"pinet/internal/telemetry"
)

// HTTPCapture is an opt-in passive HTTP/1 observer for one client on one
// interface. It never writes packet payload to storage and never decrypts
// anything; TLS, QUIC and undecryptable traffic are counted, not parsed.
// Running this alongside the separate TLS capture means two AF_PACKET sockets
// on the same interface; both are individually bounded and neither is enabled
// by default.
type HTTPCapture struct {
	Interface          string
	ClientIPv4         netip.Addr
	ClientIPv6         netip.Addr
	ClientMAC          net.HardwareAddr
	Ports              []uint16
	MaxFlows           int
	WindowBytes        int
	HistoryBytes       int
	MaxBufferBytes     int
	IdleTimeout        time.Duration
	SocketBufferBytes  int
	Key                []byte
	Emit               func(telemetry.HTTPAuditEvent)
	Receive            atomic.Uint64
	Rejected           atomic.Uint64
	NonHTTP            atomic.Uint64
	Errors             atomic.Uint64
	DirectionUncertain atomic.Uint64
	TrailingAcks       atomic.Uint64
	Emitted            atomic.Uint64
	FlowLimitRejected  atomic.Uint64
	ParsedRequests     atomic.Uint64
	ParsedResponses    atomic.Uint64
	Incomplete         atomic.Uint64
	StreamResets       atomic.Uint64
	StreamTimeouts     atomic.Uint64
	Retransmissions    atomic.Uint64
	DupRetransmissions atomic.Uint64
	Unverifiable       atomic.Uint64
	OverlapConflicts   atomic.Uint64
	OutOfOrder         atomic.Uint64
	Aggregated         atomic.Uint64
	KernelDropped      atomic.Uint64
	// Interface-level counters come from sysfs and are a different measure
	// than the AF_PACKET socket statistics counter: they count the interface,
	// not this socket's receive buffer. Both are reported, never mixed.
	IfRxPackets      atomic.Uint64
	IfrxDropped      atomic.Uint64
	IfRxMissed       atomic.Uint64
	IfRxErrors       atomic.Uint64
	IfStatisticsSeen atomic.Bool
	ActiveFlows      atomic.Uint64
	BufferedBytes    atomic.Uint64
	Running          atomic.Bool
	DropAvailable    atomic.Bool
	ifBaseline       ifStatistics
	StartedUnixNano  atomic.Int64
	// internal, set by Run
	streams map[telemetry.TCPFlowKey]*httpAuditFlow
	manager *telemetry.TCPDuplexManager
}

type ifStatistics struct {
	packets, dropped, missed, errors uint64
}

func (c *HTTPCapture) readInterfaceStatistics() (ifStatistics, error) {
	var out ifStatistics
	base := "/sys/class/net/" + c.Interface + "/statistics/"
	fields := []struct {
		file string
		dst  *uint64
	}{
		{"rx_packets", &out.packets}, {"rx_dropped", &out.dropped},
		{"rx_missed_errors", &out.missed}, {"rx_errors", &out.errors},
	}
	for _, f := range fields {
		raw, err := os.ReadFile(base + f.file)
		if err != nil {
			return out, err
		}
		v, err := strconv.ParseUint(strings.TrimSpace(string(raw)), 10, 64)
		if err != nil {
			return out, err
		}
		*f.dst = v
	}
	return out, nil
}

// reportInterfaceStatistics keeps the raw sysfs values and the delta since the
// capture started. Deltas are what belongs in a collector report.
func (c *HTTPCapture) reportInterfaceStatistics() {
	cur, err := c.readInterfaceStatistics()
	if err != nil {
		c.IfStatisticsSeen.Store(false)
		return
	}
	c.IfStatisticsSeen.Store(true)
	c.IfRxPackets.Store(cur.packets)
	c.IfrxDropped.Store(cur.dropped)
	c.IfRxMissed.Store(cur.missed)
	c.IfRxErrors.Store(cur.errors)
}

// InterfaceStatisticsSinceStart returns interface deltas since capture start.
func (c *HTTPCapture) InterfaceStatisticsSinceStart() (packets, dropped, missed, errors uint64, available bool) {
	if !c.IfStatisticsSeen.Load() || c.ifBaseline == (ifStatistics{}) {
		return 0, 0, 0, 0, false
	}
	return c.IfRxPackets.Load() - c.ifBaseline.packets, c.IfrxDropped.Load() - c.ifBaseline.dropped,
		c.IfRxMissed.Load() - c.ifBaseline.missed, c.IfRxErrors.Load() - c.ifBaseline.errors, true
}

type httpAuditFlow struct {
	stream     *telemetry.HTTPStream
	id         string
	observedAt time.Time
}

func (c *HTTPCapture) Validate() error {
	if !validInterfaceName(c.Interface) || len(c.ClientMAC) != 6 || len(c.Ports) == 0 || len(c.Ports) > 8 {
		return errors.New("HTTP capture requires an interface, client MAC and 1-8 TCP ports")
	}
	if !c.ClientIPv4.IsValid() && !c.ClientIPv6.IsValid() {
		return errors.New("HTTP capture requires an explicit client IPv4 or IPv6 address")
	}
	if c.MaxFlows < 1 || c.MaxFlows > 2048 || c.WindowBytes < 1 || c.WindowBytes > 65535 || c.HistoryBytes < 0 || c.MaxBufferBytes < 0 || c.IdleTimeout <= 0 {
		return errors.New("HTTP capture bounds are invalid")
	}
	if c.SocketBufferBytes < 0 || c.SocketBufferBytes > 64<<20 {
		return errors.New("HTTP capture socket buffer must be 0-64 MiB")
	}
	if len(c.Key) < 32 {
		return errors.New("HTTP capture requires a local HMAC key of at least 32 bytes")
	}
	for _, p := range c.Ports {
		if p == 0 {
			return errors.New("HTTP capture port must not be zero")
		}
	}
	return nil
}

// classifyPayload rejects TLS and other non-HTTP/1 client traffic before the
// parser sees it. Only a leading HTTP method token, "HTTP/" or a TLS record
// is decided; anything else stays unclassified until more bytes arrive.
func httpPayloadKind(b []byte) string {
	if len(b) == 0 {
		return "unknown"
	}
	if b[0] == 0x16 || b[0] == 0x17 {
		return "tls"
	}
	for _, m := range []string{"GET ", "HEAD ", "POST ", "PUT ", "DELETE ", "OPTIONS ", "PATCH ", "TRACE ", "CONNECT ", "HTTP/"} {
		if len(b) >= len(m) && string(b[:len(m)]) == m {
			return "http"
		}
	}
	if (b[0] < 'A' || b[0] > 'Z') && b[0] != 'H' {
		return "non_http"
	}
	return "unknown"
}

func (c *HTTPCapture) flowID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return ""
	}
	return hex.EncodeToString(b[:])
}

func (c *HTTPCapture) Run(ctx context.Context) error {
	if err := c.Validate(); err != nil {
		return err
	}
	iface, err := net.InterfaceByName(c.Interface)
	if err != nil {
		return err
	}
	manager, err := telemetry.NewTCPDuplexManager(c.MaxFlows, c.WindowBytes, c.HistoryBytes, c.MaxBufferBytes, c.IdleTimeout)
	if err != nil {
		return err
	}
	c.manager = manager
	c.streams = map[telemetry.TCPFlowKey]*httpAuditFlow{}
	defer func() { c.streams = nil }()

	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, int(htons(unix.ETH_P_ALL)))
	if err != nil {
		return fmt.Errorf("open HTTP packet socket: %w", err)
	}
	defer unix.Close(fd)
	if c.SocketBufferBytes > 0 {
		// SO_RCVBUF is capped by net.core.rmem_max; SO_RCVBUFFORCE needs
		// CAP_NET_ADMIN and is what actually honours the configured budget.
		if err = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUFFORCE, c.SocketBufferBytes); err != nil {
			if err = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, c.SocketBufferBytes); err != nil {
				return fmt.Errorf("set HTTP packet socket buffer: %w", err)
			}
		}
	}
	if err = unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: htons(unix.ETH_P_ALL), Ifindex: iface.Index}); err != nil {
		return err
	}
	if err = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 1}); err != nil {
		return err
	}
	if base, err := c.readInterfaceStatistics(); err == nil {
		c.ifBaseline = base
	}
	c.StartedUnixNano.Store(time.Now().UnixNano())
	c.Running.Store(true)
	defer c.Running.Store(false)

	readDrops := func() {
		s, err := unix.GetsockoptTpacketStats(fd, unix.SOL_PACKET, unix.PACKET_STATISTICS)
		if err != nil {
			c.DropAvailable.Store(false)
			return
		}
		c.KernelDropped.Add(uint64(s.Drops))
		c.DropAvailable.Store(true)
	}
	defer readDrops()

	closeFlow := func(k telemetry.TCPFlowKey) {
		if f := c.streams[k]; f != nil {
			f.stream.Close()
			delete(c.streams, k)
		}
	}
	packet := make([]byte, 65535)
	var sampled time.Time
	sample := func(now time.Time) {
		if now.Sub(sampled) < time.Second {
			return
		}
		for _, k := range manager.Expire(now) {
			closeFlow(k)
		}
		readDrops()
		c.reportInterfaceStatistics()
		st := manager.Stats()
		c.Retransmissions.Store(st.Retransmissions)
		c.DupRetransmissions.Store(st.DuplicateRetransmissions)
		c.Unverifiable.Store(st.UnverifiableRetransmissions)
		c.OverlapConflicts.Store(st.OverlapConflicts)
		c.OutOfOrder.Store(st.OutOfOrderSegments)
		c.Aggregated.Store(st.AggregatedSegments)
		resets, timeouts, _ := manager.DropStats()
		c.StreamResets.Store(resets)
		c.StreamTimeouts.Store(timeouts)
		c.ActiveFlows.Store(uint64(manager.Len()))
		c.BufferedBytes.Store(uint64(manager.BufferedBytes()))
		sampled = now
	}

	observe := func(now time.Time) {
		if ctx.Err() != nil {
			return
		}
		n, _, e := unix.Recvfrom(fd, packet, 0)
		if e != nil {
			if e == unix.EAGAIN || e == unix.EWOULDBLOCK || e == unix.EINTR {
				sample(now)
				return
			}
			c.Errors.Add(1)
			return
		}
		c.Receive.Add(1)
		sample(now)
		frame, ok := ParseHTTPFrame(packet[:n], c.ClientIPv4, c.ClientIPv6, c.ClientMAC)
		if !ok {
			c.Rejected.Add(1)
			return
		}
		var wanted bool
		for _, p := range c.Ports {
			if frame.ServerPort == p {
				wanted = true
				break
			}
		}
		if !wanted {
			c.Rejected.Add(1)
			return
		}
		key := telemetry.TCPFlowKey{Source: frame.ClientIP, Destination: frame.ServerIP, SourcePort: frame.ClientPort, DestinationPort: frame.ServerPort, Interface: c.Interface}
		audit := c.streams[key]
		if audit != nil {
			audit.observedAt = now
		}
		if audit == nil {
			switch httpPayloadKind(frame.Payload) {
			case "tls", "non_http":
				c.NonHTTP.Add(1)
				return
			}
			id := c.flowID()
			if id == "" {
				c.Errors.Add(1)
				return
			}
			stream, err := telemetry.NewHTTPStream(c.Key, 8, func(t telemetry.HTTPTransaction) {
				event := telemetry.HTTPAuditEventFrom(t, telemetry.HTTPAuditContext{
					ClientIP: frame.ClientIP.String(), ClientMAC: frame.ClientMAC, ServerIP: frame.ServerIP.String(),
					ClientPort: frame.ClientPort, ServerPort: frame.ServerPort, Interface: c.Interface,
					ObservedAt: audit.observedAt, FlowID: id, CaptureSource: "passive_af_packet_http1",
				})
				c.Emitted.Add(1)
				if event.Method != "" {
					c.ParsedRequests.Add(1)
				}
				if event.Status != nil {
					c.ParsedResponses.Add(1)
				}
				if event.RequestResponseStatus != "paired" {
					c.Incomplete.Add(1)
				}
				if c.Emit != nil {
					c.Emit(event)
				}
			})
			if err != nil {
				c.Errors.Add(1)
				return
			}
			audit = &httpAuditFlow{stream: stream, id: id, observedAt: now}
			c.streams[key] = audit
		}
		closed, err := manager.Observe(key, frame.FromClient, frame.Sequence, frame.SYN, frame.FIN, frame.RST, frame.Payload, now, func(fromClient bool, b []byte) error {
			if e := audit.stream.Feed(fromClient, b); e != nil {
				return e
			}
			return nil
		})
		if errors.Is(err, telemetry.ErrTCPFlowLimit) {
			c.FlowLimitRejected.Add(1)
			closeFlow(key)
			return
		}
		if err != nil {
			switch {
			case errors.Is(err, telemetry.ErrTCPTrailingAck):
				c.TrailingAcks.Add(1)
				return
			case errors.Is(err, telemetry.ErrTCPHandshake):
				c.DirectionUncertain.Add(1)
			default:
				c.Errors.Add(1)
			}
			if !closed {
				manager.Close(key)
				closed = true
			}
		}
		if closed {
			closeFlow(key)
		}
	}

	for {
		if ctx.Err() != nil {
			for k := range c.streams {
				manager.Close(k)
				closeFlow(k)
			}
			return nil
		}
		observe(time.Now())
	}
}
