package linux

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"os"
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

// DHCPLeaseClientProvider maps only current hostapd stations to unexpired
// dnsmasq IPv4 leases. It does not infer clients from routed/NAT traffic.
type DHCPLeaseClientProvider struct {
	Stations  clients.Provider
	LeasePath string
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
