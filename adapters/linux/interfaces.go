// Package linux provides read-only Linux host adapters.
package linux

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"

	"pinet/internal/network"
)

type InterfaceProvider struct {
	SysClassNet string
	ProcNetDev  string
}

func (p InterfaceProvider) Interfaces(ctx context.Context) ([]network.Interface, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	procNetDev := p.ProcNetDev
	if procNetDev == "" {
		procNetDev = "/proc/net/dev"
	}
	stats, err := readCounters(procNetDev)
	if err != nil {
		return nil, fmt.Errorf("read network counters: %w", err)
	}
	// net.Interfaces uses the current network namespace rather than sysfs,
	// which may belong to the host when only the network namespace is isolated.
	var interfaces []net.Interface
	if p.SysClassNet == "" {
		interfaces, err = net.Interfaces()
	} else {
		var entries []os.DirEntry
		entries, err = os.ReadDir(p.SysClassNet)
		if err == nil {
			for _, entry := range entries {
				iface, e := net.InterfaceByName(entry.Name())
				if e != nil {
					return nil, fmt.Errorf("read interface %q: %w", entry.Name(), e)
				}
				interfaces = append(interfaces, *iface)
			}
		}
	}
	if err != nil {
		return nil, fmt.Errorf("read interfaces: %w", err)
	}
	result := make([]network.Interface, 0, len(interfaces))
	for _, iface := range interfaces {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		addresses, err := iface.Addrs()
		if err != nil {
			return nil, fmt.Errorf("read addresses for %q: %w", iface.Name, err)
		}
		item := network.Interface{Name: iface.Name, Index: iface.Index, MTU: iface.MTU,
			Up: iface.Flags&net.FlagUp != 0, Loopback: iface.Flags&net.FlagLoopback != 0, HardwareAddr: iface.HardwareAddr.String()}
		for _, address := range addresses {
			item.Addresses = append(item.Addresses, address.String())
		}
		counters, ok := stats[iface.Name]
		if !ok {
			return nil, fmt.Errorf("counters unavailable for interface %q", iface.Name)
		}
		item.RxBytes, item.TxBytes = counters[0], counters[1]
		result = append(result, item)
	}
	return result, nil
}

func readCounters(path string) (map[string][2]uint64, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	counters := make(map[string][2]uint64)
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := scanner.Text()
		colon := strings.LastIndexByte(line, ':')
		if colon < 0 {
			continue
		}
		name := strings.TrimSpace(line[:colon])
		fields := strings.Fields(line[colon+1:])
		if len(fields) < 9 {
			return nil, fmt.Errorf("malformed counters for %q", name)
		}
		rx, err := strconv.ParseUint(fields[0], 10, 64)
		if err != nil {
			return nil, fmt.Errorf("parse rx bytes for %q: %w", name, err)
		}
		tx, err := strconv.ParseUint(fields[8], 10, 64)
		if err != nil {
			return nil, fmt.Errorf("parse tx bytes for %q: %w", name, err)
		}
		counters[name] = [2]uint64{rx, tx}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return counters, nil
}
