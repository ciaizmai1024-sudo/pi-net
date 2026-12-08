package linux

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"pinet/internal/clients"
)

const maxHostapdOutput = 1 << 20

type HostapdClientProvider struct {
	CLIPath    string
	ControlDir string
	Interface  string
	Timeout    time.Duration
}

func (p HostapdClientProvider) Clients(ctx context.Context) ([]clients.Client, error) {
	cli := p.CLIPath
	if cli == "" {
		cli = "/usr/sbin/hostapd_cli"
	}
	if !filepath.IsAbs(cli) {
		return nil, fmt.Errorf("hostapd_cli path must be absolute")
	}
	if !filepath.IsAbs(p.ControlDir) {
		return nil, fmt.Errorf("hostapd control directory must be absolute")
	}
	if !validInterfaceName(p.Interface) {
		return nil, fmt.Errorf("invalid AP interface name")
	}
	timeout := p.Timeout
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	commandCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(commandCtx, cli, "-p", p.ControlDir, "-i", p.Interface, "all_sta")
	var out boundedBuffer
	cmd.Stdout = &out
	cmd.Stderr = io.Discard
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("query hostapd stations: %w", err)
	}
	if out.overflow {
		return nil, fmt.Errorf("hostapd station response exceeds limit")
	}
	return parseHostapdStations(out.buf.String())
}

type boundedBuffer struct {
	buf      bytes.Buffer
	overflow bool
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	remaining := maxHostapdOutput - b.buf.Len()
	if remaining <= 0 {
		b.overflow = true
		return len(p), nil
	}
	if len(p) > remaining {
		_, _ = b.buf.Write(p[:remaining])
		b.overflow = true
		return len(p), nil
	}
	return b.buf.Write(p)
}

func validInterfaceName(name string) bool {
	if len(name) == 0 || len(name) > 15 {
		return false
	}
	for _, c := range name {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-' || c == '.') {
			return false
		}
	}
	return true
}

func parseHostapdStations(output string) ([]clients.Client, error) {
	result := make([]clients.Client, 0)
	var current *clients.Client
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if mac, err := net.ParseMAC(line); err == nil && len(mac) == 6 {
			normalized := strings.ToLower(mac.String())
			current = &clients.Client{MAC: normalized}
			result = append(result, *current)
			current = &result[len(result)-1]
			continue
		}
		if current == nil {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch key {
		case "signal":
			if n, err := strconv.Atoi(value); err == nil && n >= -127 && n <= 0 {
				current.RSSI = &n
			}
		case "connected_time":
			if n, err := strconv.ParseUint(value, 10, 64); err == nil {
				current.ConnectedSeconds = &n
			}
		case "rx_bytes":
			if n, err := strconv.ParseUint(value, 10, 64); err == nil {
				current.RXBytes = &n
			}
		case "tx_bytes":
			if n, err := strconv.ParseUint(value, 10, 64); err == nil {
				current.TXBytes = &n
			}
		}
	}
	sort.Slice(result, func(i, j int) bool { return result[i].MAC < result[j].MAC })
	return result, nil
}
