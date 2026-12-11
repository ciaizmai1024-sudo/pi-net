// pinet-traffic-observe is an experimental passive metadata-only observer.
// It is not deployed by PiNet and requires explicit interface, IP and MAC.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"sort"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
	"pinet/adapters/linux"
)

type key struct {
	client, remote         netip.Addr
	clientPort, remotePort uint16
	proto                  uint8
}
type flow struct {
	ClientIP        string    `json:"client_ip"`
	RemoteIP        string    `json:"remote_ip"`
	ClientPort      uint16    `json:"client_port"`
	RemotePort      uint16    `json:"remote_port"`
	Protocol        uint8     `json:"ip_protocol"`
	First           time.Time `json:"first_observed"`
	Last            time.Time `json:"last_observed"`
	UploadBytes     uint64    `json:"upload_ip_bytes"`
	DownloadBytes   uint64    `json:"download_ip_bytes"`
	UploadPackets   uint64    `json:"upload_packets"`
	DownloadPackets uint64    `json:"download_packets"`
	PeakUpload      uint64    `json:"peak_upload_ip_bytes_per_second_bucket"`
	PeakDownload    uint64    `json:"peak_download_ip_bytes_per_second_bucket"`
	ObservedSpan    float64   `json:"observed_span_seconds"`
	AverageUpload   *float64  `json:"average_upload_ip_bytes_per_second,omitempty"`
	AverageDownload *float64  `json:"average_download_ip_bytes_per_second,omitempty"`
	bucket          int64
	up, down        uint64
}

func run() error {
	fs := flag.NewFlagSet("pinet-traffic-observe", flag.ContinueOnError)
	ifaceName := fs.String("interface", "", "one observation interface (required)")
	ipStr := fs.String("client-ip", "", "single client IP (required)")
	macStr := fs.String("client-mac", "", "client Ethernet MAC (required)")
	duration := fs.Duration("duration", time.Minute, "capture duration (1s to 30m)")
	limit := fs.Int("max-flows", 2048, "maximum distinct observed tuples (1-2048)")
	includeIPv6 := fs.Bool("include-ipv6", false, "discover IPv6 unicast addresses from client Ethernet MAC")
	interactive := fs.Bool("interactive-stages", false, "read phase markers from stdin; experimental, no safety monitor")
	if e := fs.Parse(os.Args[1:]); e != nil {
		return e
	}
	if fs.NArg() != 0 || *ifaceName == "" || *duration < time.Second || *duration > 30*time.Minute || *limit < 1 || *limit > 2048 {
		return fmt.Errorf("explicit interface/client and bounded duration/flow limit required")
	}
	ip, e := netip.ParseAddr(*ipStr)
	if e != nil || !ip.IsValid() || (*includeIPv6 && !ip.Is4()) {
		return fmt.Errorf("invalid client IP")
	}
	ip = ip.Unmap()
	mac, e := net.ParseMAC(*macStr)
	if e != nil || len(mac) != 6 {
		return fmt.Errorf("invalid client Ethernet MAC")
	}
	iface, e := net.InterfaceByName(*ifaceName)
	if e != nil {
		return e
	}
	fd, e := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, int((uint16(unix.ETH_P_ALL)<<8)|(uint16(unix.ETH_P_ALL)>>8)))
	if e != nil {
		return e
	}
	defer unix.Close(fd)
	if e = unix.Bind(fd, &unix.SockaddrLinklayer{Ifindex: iface.Index, Protocol: (uint16(unix.ETH_P_ALL) << 8) | (uint16(unix.ETH_P_ALL) >> 8)}); e != nil {
		return e
	}
	if e = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 1}); e != nil {
		return e
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	start := time.Now()
	end := start.Add(*duration)
	buf := make([]byte, 65536)
	flows := map[key]*flow{}
	var packets, rejected, overflow uint64
	var ps phases
	var marks <-chan string
	if *interactive {
		ch := make(chan string, 16)
		marks = ch
		go func() {
			defer close(ch)
			s := bufio.NewScanner(os.Stdin)
			s.Buffer(make([]byte, 128), 1024)
			for s.Scan() {
				select {
				case ch <- s.Text():
				case <-ctx.Done():
					return
				}
			}
		}()
	}
loop:
	for time.Now().Before(end) && ctx.Err() == nil {
		select {
		case name, ok := <-marks:
			if !ok {
				marks = nil
				break
			}
			now := time.Now()
			err := ps.mark(name, now)
			if err != nil {
				fmt.Fprintf(os.Stderr, "phase rejected: %s\n", err)
			} else {
				fmt.Fprintf(os.Stderr, "phase %s confirmed %s\n", name, now.UTC().Format(time.RFC3339Nano))
			}
			if ps.finished {
				break loop
			}
		default:
		}
		n, addr, err := unix.Recvfrom(fd, buf, 0)
		if err != nil {
			if err == unix.EINTR || err == unix.EAGAIN || err == unix.EWOULDBLOCK {
				continue
			}
			return err
		}
		if a, ok := addr.(*unix.SockaddrLinklayer); ok && a.Pkttype == unix.PACKET_LOOPBACK {
			continue
		}
		packets++
		var p linux.TrafficPacket
		var ok bool
		if *includeIPv6 {
			p, ok = linux.ParseTrafficWithIPv6MAC(buf[:n], ip, mac)
		} else {
			p, ok = linux.ParseTrafficPacket(buf[:n], ip, mac)
		}
		if !ok {
			rejected++
			continue
		}
		ps.observe(p.Upload, p.IPBytes)
		k := key{p.ClientIP, p.RemoteIP, p.ClientPort, p.RemotePort, p.Protocol}
		v := flows[k]
		now := time.Now().UTC()
		if v == nil {
			if len(flows) >= *limit {
				overflow++
				continue
			}
			v = &flow{ClientIP: p.ClientIP.String(), RemoteIP: p.RemoteIP.String(), ClientPort: p.ClientPort, RemotePort: p.RemotePort, Protocol: p.Protocol, First: now}
			flows[k] = v
		}
		v.Last = now
		second := now.Unix()
		if v.bucket != second {
			v.bucket = second
			v.up = 0
			v.down = 0
		}
		if p.Upload {
			v.UploadBytes += uint64(p.IPBytes)
			v.UploadPackets++
			v.up += uint64(p.IPBytes)
			if v.up > v.PeakUpload {
				v.PeakUpload = v.up
			}
		} else {
			v.DownloadBytes += uint64(p.IPBytes)
			v.DownloadPackets++
			v.down += uint64(p.IPBytes)
			if v.down > v.PeakDownload {
				v.PeakDownload = v.down
			}
		}
	}
	ps.close(time.Now())
	var drops any = nil
	if s, err := unix.GetsockoptTpacketStats(fd, unix.SOL_PACKET, unix.PACKET_STATISTICS); err == nil {
		drops = s.Drops
	}
	list := make([]*flow, 0, len(flows))
	for _, v := range flows {
		v.ObservedSpan = v.Last.Sub(v.First).Seconds()
		if v.ObservedSpan > 0 {
			up, down := float64(v.UploadBytes)/v.ObservedSpan, float64(v.DownloadBytes)/v.ObservedSpan
			v.AverageUpload = &up
			v.AverageDownload = &down
		}
		list = append(list, v)
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].ClientIP != list[j].ClientIP {
			return list[i].ClientIP < list[j].ClientIP
		}
		if list[i].RemoteIP != list[j].RemoteIP {
			return list[i].RemoteIP < list[j].RemoteIP
		}
		return list[i].ClientPort < list[j].ClientPort
	})
	return json.NewEncoder(os.Stdout).Encode(map[string]any{"client_ip": ip.String(), "client_mac": mac.String(), "interface": *ifaceName, "start": start.UTC(), "end": time.Now().UTC(), "packets_received": packets, "rejected_or_unmatched": rejected, "flow_limit_dropped_packets": overflow, "kernel_drops": drops, "byte_semantics": "observed IP-layer bytes; retransmissions included, offloads can affect packet counts; not application bytes", "domain_correlation": "unavailable", "connection_lifetime": "unavailable; tuples can be reused", "phase_time_semantics": "observer processing time, not kernel packet arrival; queued packets can cross a phase boundary", "phases": ps.items, "phase_finished": ps.finished, "phase_clock_discontinuity": ps.clockDiscontinuity, "flows": list})
}
func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
