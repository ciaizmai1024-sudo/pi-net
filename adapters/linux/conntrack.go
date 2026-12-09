package linux

import (
	"context"
	"fmt"
	"net/netip"
	"sort"

	"github.com/mdlayher/netlink"
	"github.com/ti-mo/conntrack"
	"pinet/internal/clients"
	"pinet/internal/connections"
)

// FlowDumper intentionally exposes only the non-mutating conntrack dump API.
type FlowDumper interface {
	Dump(*conntrack.DumpOptions) ([]conntrack.Flow, error)
	Close() error
}
type FlowDumperOpener func() (FlowDumper, error)

type ConntrackProvider struct {
	Clients clients.Provider
	Open    FlowDumperOpener
}

func (p ConntrackProvider) Connections(ctx context.Context) ([]connections.Connection, error) {
	if p.Clients == nil {
		return nil, fmt.Errorf("active AP client provider is required")
	}
	clientsNow, err := p.Clients.Clients(ctx)
	if err != nil {
		return nil, fmt.Errorf("read AP clients: %w", err)
	}
	byIP := make(map[netip.Addr]string, len(clientsNow))
	for _, client := range clientsNow {
		if ip, err := netip.ParseAddr(client.IPv4); err == nil {
			byIP[ip] = client.MAC
		}
		for _, raw := range client.IPv6 {
			if ip, err := netip.ParseAddr(raw); err == nil && ip.Is6() {
				byIP[ip] = client.MAC
			}
		}
	}
	if len(byIP) == 0 {
		return []connections.Connection{}, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	open := p.Open
	if open == nil {
		open = func() (FlowDumper, error) { return conntrack.Dial(&netlink.Config{}) }
	}
	dumper, err := open()
	if err != nil {
		return nil, fmt.Errorf("open conntrack netlink: %w", err)
	}
	defer dumper.Close()
	flows, err := dumper.Dump(nil)
	if err != nil {
		return nil, fmt.Errorf("dump conntrack: %w", err)
	}
	result := make([]connections.Connection, 0)
	for _, flow := range flows {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		tuple := flow.TupleOrig
		if !tuple.IP.SourceAddress.IsValid() || !tuple.IP.DestinationAddress.IsValid() {
			continue
		}
		mac, ok := byIP[tuple.IP.SourceAddress]
		if !ok {
			continue
		}
		item := connections.Connection{ClientMAC: mac, ClientIP: tuple.IP.SourceAddress.String(), DestinationIP: tuple.IP.DestinationAddress.String(), Protocol: protocolName(tuple.Proto.Protocol), SourcePort: tuple.Proto.SourcePort, DestinationPort: tuple.Proto.DestinationPort, State: flowState(flow), UploadBytes: flow.CountersOrig.Bytes, DownloadBytes: flow.CountersReply.Bytes, UploadPackets: flow.CountersOrig.Packets, DownloadPackets: flow.CountersReply.Packets, ByteCountersAvailable: flow.CountersOrig.Packets > 0 || flow.CountersReply.Packets > 0, NAT: flow.Status&conntrack.StatusNATMask != 0}
		result = append(result, item)
	}
	sort.Slice(result, func(i, j int) bool {
		a, b := result[i], result[j]
		if a.ClientIP != b.ClientIP {
			return a.ClientIP < b.ClientIP
		}
		if a.DestinationIP != b.DestinationIP {
			return a.DestinationIP < b.DestinationIP
		}
		if a.DestinationPort != b.DestinationPort {
			return a.DestinationPort < b.DestinationPort
		}
		return a.Protocol < b.Protocol
	})
	return result, nil
}

func protocolName(protocol uint8) string {
	switch protocol {
	case 1:
		return "ICMP"
	case 6:
		return "TCP"
	case 17:
		return "UDP"
	case 58:
		return "ICMPv6"
	case 132:
		return "SCTP"
	default:
		return fmt.Sprintf("IP-%d", protocol)
	}
}
func flowState(flow conntrack.Flow) string {
	if flow.ProtoInfo.TCP != nil {
		switch flow.ProtoInfo.TCP.State {
		case 1:
			return "SYN_SENT"
		case 2:
			return "SYN_RECV"
		case 3:
			return "ESTABLISHED"
		case 4:
			return "FIN_WAIT"
		case 5:
			return "CLOSE_WAIT"
		case 6:
			return "LAST_ACK"
		case 7:
			return "TIME_WAIT"
		case 8:
			return "CLOSE"
		case 9:
			return "SYN_SENT2"
		case 10:
			return "NEW_SYN_RECV"
		}
	}
	if flow.Status&conntrack.StatusSeenReply != 0 {
		return "REPLIED"
	}
	return "TRACKED"
}
