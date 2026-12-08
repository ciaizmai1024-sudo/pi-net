package linux

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"pinet/internal/clients"
)

type staticClientProvider []clients.Client

func (s staticClientProvider) Clients(context.Context) ([]clients.Client, error) {
	return append([]clients.Client(nil), s...), nil
}

type staticIPv6Neighbors struct {
	rows []clients.IPv6Neighbor
	err  error
}

func (s staticIPv6Neighbors) IPv6Neighbors(context.Context, string) ([]clients.IPv6Neighbor, error) {
	return s.rows, s.err
}

func TestReadDHCPLeases(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dnsmasq.leases")
	data := `2000 02:11:22:33:44:55 100.64.66.20 phone-a *
900 02:aa:bb:cc:dd:ee 100.64.66.21 expired *
0 02:aa:bb:cc:dd:ff 100.64.66.22 * id
2000 02:00:00:00:00:01 2001:db8::1 ipv6 *
invalid record`
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	got, err := readDHCPLeases(path, time.Unix(1000, 0))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].IPv4 != "100.64.66.20" || got[0].Hostname != "phone-a" || got[1].Expiry != 0 || got[1].Hostname != "" {
		t.Fatalf("%+v", got)
	}
}

func TestDHCPLeaseProviderJoinsOnlyOnlineStations(t *testing.T) {
	path := filepath.Join(t.TempDir(), "leases")
	if err := os.WriteFile(path, []byte("2000 02:11:22:33:44:55 100.64.66.20 phone-a *\n"), 0600); err != nil {
		t.Fatal(err)
	}
	provider := DHCPLeaseClientProvider{Stations: staticClientProvider{{MAC: "02:11:22:33:44:55"}, {MAC: "02:aa:bb:cc:dd:ee"}}, LeasePath: path, Now: func() time.Time { return time.Unix(1000, 0) }}
	got, err := provider.Clients(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].IPv4 != "100.64.66.20" || got[0].Hostname != "phone-a" || got[1].IPv4 != "" {
		t.Fatalf("%+v", got)
	}
}

func TestIPv6NeighborEnrichmentMatchesMAC(t *testing.T) {
	provider := DHCPLeaseClientProvider{Stations: staticClientProvider{{MAC: "02:11:22:33:44:55"}, {MAC: "02:aa:bb:cc:dd:ee"}}, Interface: "wlan0", Neighbors: staticIPv6Neighbors{rows: []clients.IPv6Neighbor{{MAC: "02:11:22:33:44:55", IP: "fd00::20"}, {MAC: "02:11:22:33:44:55", IP: "fe80::1234"}, {MAC: "02:11:22:33:44:55", IP: "fd00::20"}}}}
	got, err := provider.Clients(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].IPv6Status != "observed" || len(got[0].IPv6) != 2 || got[0].IPv6[0] != "fd00::20" || got[1].IPv6Status != "no_neighbor_entry" {
		t.Fatalf("%+v", got)
	}
}
func TestIPv6NeighborFailureIsReportedWithoutLosingIPv4Client(t *testing.T) {
	provider := DHCPLeaseClientProvider{Stations: staticClientProvider{{MAC: "02:11:22:33:44:55"}}, Neighbors: staticIPv6Neighbors{err: os.ErrPermission}}
	got, err := provider.Clients(context.Background())
	if err != nil || len(got) != 1 || got[0].IPv6Status != "unavailable" {
		t.Fatalf("%+v %v", got, err)
	}
}

func TestDHCPLeaseFileSizeLimit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "huge")
	if err := os.WriteFile(path, make([]byte, maxLeaseFileBytes+1), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readDHCPLeases(path, time.Now()); err == nil {
		t.Fatal("oversize lease file accepted")
	}
}
