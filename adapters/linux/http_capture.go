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
	Interface         string
	ClientIPv4        netip.Addr
	ClientIPv6        netip.Addr
	ClientMAC         net.HardwareAddr
	Ports             []uint16
	MaxFlows          int
	WindowBytes       int
	HistoryBytes      int
	MaxBufferBytes    int
	IdleTimeout       time.Duration
	SocketBufferBytes int
	Key               []byte
	Emit              func(telemetry.HTTPAuditEvent)
	// OnPacket sees every accepted observation with the packet's receive time in
	// the socket timestamp clock, the direction, and the IP-layer byte length.
	// IP-layer bytes include headers and retransmissions and must never be
	// presented as an application-layer size.
	OnPacket func(at time.Time, fromClient bool, ipBytes int)
	// OnBytes sees only bytes the reassembly actually delivered to the protocol
	// parser, so a retransmission is not counted twice. Retransmitted bytes are
	// reported by the aggregate TCP counters instead.
	OnBytes            func(at time.Time, fromClient bool, payloadBytes int)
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
	// Truncated counts frames the kernel reported as longer than the frame
	// buffer, so their TCP payload is only partially observed.
	Truncated         atomic.Uint64
	TimestampsMissing atomic.Uint64
	// TimestampSource says which clock stamped the packets: a kernel socket
	// timestamp, the application clock, or unknown before the socket exists.
	TimestampSource     atomic.Value
	SocketBufferSet     atomic.Int64
	SocketBufferWant    atomic.Int64
	FrameBuffersBytes   atomic.Int64
	TCPWindowOverflows  atomic.Uint64
	TCPDirectSegments   atomic.Uint64
	TCPBufferedSegments atomic.Uint64
	TCPDiscardedBytes   atomic.Uint64
	TCPTailDrops        atomic.Uint64
	// Interface-level counters come from sysfs and are a different measure
	// than the AF_PACKET socket statistics counter: they count the interface,
	// not this socket's receive buffer. Both are reported, never mixed.
	IfRxPackets        atomic.Uint64
	IfrxDropped        atomic.Uint64
	IfRxMissed         atomic.Uint64
	IfRxErrors         atomic.Uint64
	IfStatisticsSeen   atomic.Bool
	SocketBufferForced atomic.Bool
	// BatchReceive reports whether recvmmsg batching is active; it is true from
	// the start of Run unless the kernel rejects the call.
	BatchReceive    atomic.Bool
	ActiveFlows     atomic.Uint64
	BufferedBytes   atomic.Uint64
	Running         atomic.Bool
	DropAvailable   atomic.Bool
	ifBaseline      ifStatistics
	StartedUnixNano atomic.Int64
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
		forced := false
		if err = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUFFORCE, c.SocketBufferBytes); err == nil {
			forced = true
		} else if err = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, c.SocketBufferBytes); err != nil {
			return fmt.Errorf("set HTTP packet socket buffer: %w", err)
		}
		c.SocketBufferWant.Store(int64(c.SocketBufferBytes))
		c.SocketBufferForced.Store(forced)
		// The kernel stores twice the requested value and returns that, so the
		// effective size is read back rather than assumed.
		if v, e := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF); e == nil {
			c.SocketBufferSet.Store(int64(v))
		}
	}
	if source, err := enableKernelSocketTimestamps(fd); err == nil {
		c.TimestampSource.Store(source)
	} else {
		c.TimestampSource.Store("application_clock")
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
	c.BatchReceive.Store(true)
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
		c.TCPWindowOverflows.Store(st.WindowOverflows)
		c.TCPDirectSegments.Store(st.DirectSegments)
		c.TCPBufferedSegments.Store(st.BufferedSegments)
		c.TCPDiscardedBytes.Store(st.DiscardedBytes)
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

	macLabel := c.ClientMAC.String()
	// handle processes one observed frame. at is the packet's receive time in
	// the socket's timestamp clock, ref is the application clock of the batch,
	// and they are deliberately kept separate: queue or batch delay must not
	// move a packet into a later accounting window.
	handle := func(packet []byte, at, ref time.Time) {
		c.Receive.Add(1)
		frame, ok := ParseHTTPFrame(packet, c.ClientIPv4, c.ClientIPv6, c.ClientMAC)
		if !ok {
			c.Rejected.Add(1)
			return
		}
		// Packet accounting runs on the accepted frame only, so rejected and
		// non-matching observations never enter a phase total.
		if c.OnPacket != nil {
			c.OnPacket(at, frame.FromClient, len(packet))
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
			audit.observedAt = at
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
					ClientIP: frame.ClientIP.String(), ClientMAC: macLabel, ServerIP: frame.ServerIP.String(),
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
			audit = &httpAuditFlow{stream: stream, id: id, observedAt: at}
			c.streams[key] = audit
		}
		// Flow bookkeeping uses the application clock, not the packet timestamp:
		// a reordered or delayed packet has an older receive time and must not
		// look like a flow restart. The packet time stays available for report
		// attribution, where it is the correct clock.
		closed, err := manager.Observe(key, frame.FromClient, frame.Sequence, frame.SYN, frame.FIN, frame.RST, frame.Payload, ref, func(fromClient bool, b []byte) error {
			// The packet time is passed in from the enclosing observation, so the
			// byte accounting uses the clock the packet was received on rather
			// than the moment the reassembly happened to deliver it.
			if c.OnBytes != nil && len(b) > 0 {
				c.OnBytes(at, fromClient, len(b))
			}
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

	batch, msgs := newCaptureBatch(httpCaptureBatchSlots)
	footprint := 0
	for i := range batch {
		footprint += cap(batch[i].buf) + cap(batch[i].oob)
	}
	c.FrameBuffersBytes.Store(int64(footprint))
	batched := true
	fallbackSlot := captureSlot{buf: make([]byte, httpCaptureFrameMax), oob: make([]byte, 64)}
	for {
		if ctx.Err() != nil {
			for k := range c.streams {
				manager.Close(k)
				closeFlow(k)
			}
			return nil
		}
		if !batched {
			// A kernel or libc that rejects recvmmsg still works through the
			// single-datagram path; the difference is only syscall overhead.
			n, oobn, _, _, e := unix.Recvmsg(fd, fallbackSlot.buf, fallbackSlot.oob, 0)
			if e != nil {
				if e == unix.EAGAIN || e == unix.EINTR {
					sample(time.Now())
					continue
				}
				c.Errors.Add(1)
				continue
			}
			ref := time.Now()
			at, ok := kernelSocketTimestamp(fallbackSlot.oob[:oobn])
			if !ok {
				c.TimestampsMissing.Add(1)
				at = ref
			}
			handle(fallbackSlot.buf[:n], at, ref)
			sample(ref)
			continue
		}
		n, e := recvmmsgFrames(fd, msgs)
		if e != nil {
			switch e {
			case unix.EAGAIN, unix.EINTR:
				sample(time.Now())
			case unix.ENOSYS, unix.EOPNOTSUPP, unix.EINVAL, unix.ENOTTY, unix.EMSGSIZE:
				batched = false
				c.BatchReceive.Store(false)
			default:
				c.Errors.Add(1)
			}
			continue
		}
		ref := time.Now()
		for i := 0; i < n; i++ {
			length := int(msgs[i].n)
			if msgs[i].hdr.Flags&unix.MSG_TRUNC != 0 {
				c.Truncated.Add(1)
			}
			if length <= 0 || length > len(batch[i].buf) {
				continue
			}
			at, ok := kernelSocketTimestamp(batch[i].oob)
			if !ok {
				c.TimestampsMissing.Add(1)
				at = ref
			}
			handle(batch[i].buf[:length], at, ref)
		}
		sample(ref)
	}
}

// TimestampSourceLabel reports which clock stamped observed packets.
// KernelTimestampsActive reports whether observations carry kernel receive
// times. A mark boundary may only be called kernel-precise while this is true.
func (c *HTTPCapture) KernelTimestampsActive() bool {
	if v, ok := c.TimestampSource.Load().(string); ok {
		return v != "" && v != "application_clock"
	}
	return false
}

func (c *HTTPCapture) TimestampSourceLabel() string {
	if v, ok := c.TimestampSource.Load().(string); ok && v != "" {
		return v
	}
	return "unknown"
}
