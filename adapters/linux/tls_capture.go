package linux

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
	"pinet/internal/telemetry"
)

// TLSCapture is opt-in and observes only packets from one explicit client.
// It never writes packet payload to storage; emit must not block.
type TLSCapture struct {
	Interface          string
	ClientIP           netip.Addr
	ClientMAC          net.HardwareAddr
	DestinationPort    uint16
	Emit               func(telemetry.TLSFlowEvent)
	Received           atomic.Uint64
	Rejected           atomic.Uint64
	Errors             atomic.Uint64
	Emitted            atomic.Uint64
	KernelDropped      atomic.Uint64
	ActiveFlows        atomic.Uint64
	PrefixBytes        atomic.Uint64
	Running            atomic.Bool
	DropStatsAvailable atomic.Bool
	StartedUnixNano    atomic.Int64
}

// updateDropStatistics consumes one reset-on-read kernel delta. Only the
// capture goroutine calls this; readers access the atomics concurrently.
func (c *TLSCapture) updateDropStatistics(read func() (*unix.TpacketStats, error)) {
	s, err := read()
	if err != nil {
		c.DropStatsAvailable.Store(false)
		return
	}
	c.KernelDropped.Add(uint64(s.Drops))
	c.DropStatsAvailable.Store(true)
}

func (c *TLSCapture) Run(ctx context.Context) error {
	if !validInterfaceName(c.Interface) || !c.ClientIP.IsValid() || len(c.ClientMAC) != 6 || c.DestinationPort == 0 {
		return fmt.Errorf("TLS capture requires interface, client IP/MAC and port")
	}
	iface, err := net.InterfaceByName(c.Interface)
	if err != nil {
		return err
	}
	manager, err := telemetry.NewFlowManager(256, 16384, 30*time.Second)
	if err != nil {
		return err
	}
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, int(htons(unix.ETH_P_ALL)))
	if err != nil {
		return fmt.Errorf("open TLS packet socket: %w", err)
	}
	defer unix.Close(fd)
	if err = unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: htons(unix.ETH_P_ALL), Ifindex: iface.Index}); err != nil {
		return err
	}
	if err = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 1}); err != nil {
		return err
	}
	c.StartedUnixNano.Store(time.Now().UnixNano())
	c.Running.Store(true)
	defer c.Running.Store(false)
	readDrops := func() {
		c.updateDropStatistics(func() (*unix.TpacketStats, error) {
			return unix.GetsockoptTpacketStats(fd, unix.SOL_PACKET, unix.PACKET_STATISTICS)
		})
	}
	defer readDrops()
	packet := make([]byte, 65535)
	var sampled time.Time
	sample := func(now time.Time) {
		if now.Sub(sampled) < time.Second {
			return
		}
		manager.Expire(now)
		readDrops()
		flows, bytes := manager.Snapshot()
		c.ActiveFlows.Store(uint64(flows))
		c.PrefixBytes.Store(uint64(bytes))
		sampled = now
	}
	for {
		if ctx.Err() != nil {
			return nil
		}
		n, _, e := unix.Recvfrom(fd, packet, 0)
		if e != nil {
			if e == unix.EAGAIN || e == unix.EWOULDBLOCK || e == unix.EINTR {
				sample(time.Now())
				continue
			}
			return e
		}
		c.Received.Add(1)
		sample(time.Now())
		frame, ok := ParseTLSFrame(packet[:n], c.ClientIP, c.ClientMAC, c.DestinationPort)
		if !ok {
			c.Rejected.Add(1)
			continue
		}
		key := telemetry.TCPFlowKey{Source: frame.Source, Destination: frame.Destination, SourcePort: frame.SourcePort, DestinationPort: frame.DestinationPort, Interface: c.Interface}
		event, e := manager.Observe(key, frame.SourceMAC, frame.Sequence, frame.SYN, frame.FIN, frame.RST, frame.Payload, time.Now())
		if e != nil {
			c.Errors.Add(1)
			continue
		}
		if event != nil {
			c.Emitted.Add(1)
			if c.Emit != nil {
				c.Emit(*event)
			}
		}
	}
}
