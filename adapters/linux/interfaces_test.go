package linux

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestInterfaceProviderUsesNetworkNamespace(t *testing.T) {
	p := InterfaceProvider{}
	ifaces, err := p.Interfaces(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, iface := range ifaces {
		if iface.Loopback && iface.Name == "lo" {
			return
		}
	}
	t.Fatal("loopback interface not found")
}

func TestInterfaceProviderRejectsMissingCounters(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dev")
	if err := os.WriteFile(path, []byte("header\n"), 0600); err != nil {
		t.Fatal(err)
	}
	_, err := (InterfaceProvider{ProcNetDev: path}).Interfaces(context.Background())
	if err == nil {
		t.Fatal("missing counters reported as zero")
	}
}

func TestReadCounters(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dev")
	data := "Inter-| Receive | Transmit\n face |bytes packets errs drop fifo frame compressed multicast|bytes packets errs drop fifo colls carrier compressed\n eth0: 100 2 0 0 0 0 0 0 200 3 0 0 0 0 0 0\n wlan:0: 9 1 0 0 0 0 0 0 8 1 0 0 0 0 0 0\n"
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	got, err := readCounters(path)
	if err != nil {
		t.Fatal(err)
	}
	if got["eth0"] != [2]uint64{100, 200} || got["wlan:0"] != [2]uint64{9, 8} {
		t.Fatalf("counters: %#v", got)
	}
}

func TestReadCountersMalformed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dev")
	if err := os.WriteFile(path, []byte("eth0: nope 0 0 0 0 0 0 0 0\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readCounters(path); err == nil {
		t.Fatal("malformed counter accepted")
	}
}
