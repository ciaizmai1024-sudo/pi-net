package linux

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"pinet/internal/clients"
)

const maxLeaseFileBytes = 4 << 20

type DHCPLease struct {
	MAC      string
	IPv4     string
	Hostname string
	Expiry   int64
}

// DHCPLeaseClientProvider maps current hostapd stations to unexpired dnsmasq
// IPv4 leases and same-interface IPv6 neighbor entries by MAC. Neighbor mapping
// is best-effort and does not infer clients from routed/NAT traffic.
type DHCPLeaseClientProvider struct {
	Stations  clients.Provider
	LeasePath string
	Interface string
	Neighbors clients.IPv6NeighborProvider
	Now       func() time.Time
}

func (p DHCPLeaseClientProvider) Clients(ctx context.Context) ([]clients.Client, error) {
	if p.Stations == nil {
		return nil, fmt.Errorf("AP station provider is required")
	}
	stations, err := p.Stations.Clients(ctx)
	if err != nil {
		return nil, err
	}
	for i := range stations {
		stations[i].IPv6Status = "not_configured"
	}
	if p.Neighbors != nil && len(stations) > 0 {
		neighbors, neighborErr := p.Neighbors.IPv6Neighbors(ctx, p.Interface)
		if neighborErr != nil {
			for i := range stations {
				stations[i].IPv6Status = "unavailable"
			}
		} else {
			byMAC := make(map[string][]string)
			for _, neighbor := range neighbors {
				mac, err := net.ParseMAC(neighbor.MAC)
				ip := net.ParseIP(neighbor.IP)
				if err == nil && len(mac) == 6 && ip != nil && ip.To4() == nil {
					canonical := strings.ToLower(mac.String())
					byMAC[canonical] = append(byMAC[canonical], ip.String())
				}
			}
			for mac := range byMAC {
				sort.Strings(byMAC[mac])
				byMAC[mac] = uniqueStrings(byMAC[mac])
			}
			for i := range stations {
				if ips := byMAC[strings.ToLower(stations[i].MAC)]; len(ips) > 0 {
					stations[i].IPv6 = ips
					stations[i].IPv6Status = "observed"
				} else {
					stations[i].IPv6Status = "no_neighbor_entry"
				}
			}
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if p.LeasePath == "" {
		return stations, nil
	}
	now := time.Now()
	if p.Now != nil {
		now = p.Now()
	}
	leases, err := readDHCPLeases(p.LeasePath, now)
	if err != nil {
		return nil, fmt.Errorf("read DHCP leases: %w", err)
	}
	byMAC := make(map[string]DHCPLease, len(leases))
	for _, lease := range leases {
		if old, ok := byMAC[lease.MAC]; !ok || lease.Expiry > old.Expiry {
			byMAC[lease.MAC] = lease
		}
	}
	for i := range stations {
		if lease, ok := byMAC[strings.ToLower(stations[i].MAC)]; ok {
			stations[i].IPv4 = lease.IPv4
			stations[i].Hostname = lease.Hostname
		}
	}
	return stations, nil
}

func uniqueStrings(values []string) []string {
	if len(values) < 2 {
		return values
	}
	out := values[:1]
	for _, value := range values[1:] {
		if value != out[len(out)-1] {
			out = append(out, value)
		}
	}
	return out
}

func readDHCPLeases(path string, now time.Time) ([]DHCPLease, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if info.Size() > maxLeaseFileBytes {
		return nil, fmt.Errorf("lease file exceeds %d bytes", maxLeaseFileBytes)
	}
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 4096), 64*1024)
	leases := make([]DHCPLease, 0)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 5 {
			continue
		}
		expiry, err := strconv.ParseInt(fields[0], 10, 64)
		if err != nil || expiry < 0 {
			continue
		}
		mac, err := net.ParseMAC(fields[1])
		if err != nil || len(mac) != 6 {
			continue
		}
		ip := net.ParseIP(fields[2])
		if ip == nil || ip.To4() == nil {
			continue
		}
		if expiry != 0 && expiry <= now.Unix() {
			continue
		}
		hostname := fields[3]
		if hostname == "*" {
			hostname = ""
		}
		leases = append(leases, DHCPLease{MAC: strings.ToLower(mac.String()), IPv4: ip.To4().String(), Hostname: hostname, Expiry: expiry})
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return leases, nil
}
