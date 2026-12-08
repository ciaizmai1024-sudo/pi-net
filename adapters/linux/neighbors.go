package linux

import (
	"context"
	"fmt"
	"net"
	"strings"

	"github.com/vishvananda/netlink"
	"pinet/internal/clients"
)

type NetlinkIPv6NeighborProvider struct{}

func (NetlinkIPv6NeighborProvider) IPv6Neighbors(ctx context.Context, interfaceName string) ([]clients.IPv6Neighbor, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	iface, err := net.InterfaceByName(interfaceName)
	if err != nil {
		return nil, fmt.Errorf("find neighbor interface: %w", err)
	}
	neighbors, err := netlink.NeighList(iface.Index, netlink.FAMILY_V6)
	if err != nil {
		return nil, fmt.Errorf("dump IPv6 neighbors: %w", err)
	}
	result := make([]clients.IPv6Neighbor, 0)
	for _, neighbor := range neighbors {
		if neighbor.IP == nil || len(neighbor.HardwareAddr) != 6 {
			continue
		}
		if neighbor.State&(netlink.NUD_INCOMPLETE|netlink.NUD_FAILED) != 0 {
			continue
		}
		ip := neighbor.IP.To16()
		if ip == nil || ip.IsUnspecified() || ip.IsMulticast() {
			continue
		}
		result = append(result, clients.IPv6Neighbor{MAC: strings.ToLower(neighbor.HardwareAddr.String()), IP: ip.String()})
	}
	return result, nil
}
