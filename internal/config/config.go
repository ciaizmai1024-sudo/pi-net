// Package config parses server configuration while keeping exposure opt-in.
package config

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
)

type Config struct {
	Port                int
	DatabasePath        string
	ListenAddresses     []string
	AllowedCIDRs        []*net.IPNet
	HostapdControlDir   string
	APInterface         string
	HostapdCLI          string
	DHCPLeaseFile       string
	DNSCaptureInterface string
	PolicyFile          string
}

type listFlag []string

func (l *listFlag) String() string         { return strings.Join(*l, ",") }
func (l *listFlag) Set(value string) error { *l = append(*l, value); return nil }

func Parse(args []string, output io.Writer) (Config, error) {
	var c Config
	var addresses, cidrs listFlag
	fs := flag.NewFlagSet("pinet", flag.ContinueOnError)
	fs.SetOutput(output)
	fs.IntVar(&c.Port, "port", 8080, "API port (1–65535)")
	fs.StringVar(&c.DatabasePath, "db", "", "optional SQLite settings database path")
	fs.StringVar(&c.HostapdControlDir, "hostapd-control-dir", "", "hostapd control socket directory; enables AP client inventory")
	fs.StringVar(&c.APInterface, "ap-interface", "", "AP interface name required with -hostapd-control-dir")
	fs.StringVar(&c.HostapdCLI, "hostapd-cli", "/usr/sbin/hostapd_cli", "absolute hostapd_cli executable path")
	fs.StringVar(&c.DHCPLeaseFile, "dhcp-lease-file", "", "optional dnsmasq IPv4 lease file to enrich online AP clients")
	fs.StringVar(&c.DNSCaptureInterface, "dns-capture-interface", "", "opt-in interface for bounded DNS UDP query metadata capture (requires CAP_NET_RAW)")
	fs.StringVar(&c.PolicyFile, "policy-file", "", "optional private JSON AP policy file; read-only dry-run, never enforced")
	fs.Var(&addresses, "listen-address", "listen on this exact IP (repeatable; default 127.0.0.1)")
	fs.Var(&cidrs, "allow-cidr", "allow client source addresses in this CIDR (repeatable)")
	if err := fs.Parse(args); err != nil {
		return Config{}, err
	}
	if fs.NArg() != 0 {
		return Config{}, errors.New("unexpected positional arguments")
	}
	if c.Port < 1 || c.Port > 65535 {
		return Config{}, fmt.Errorf("invalid port %d", c.Port)
	}
	if len(addresses) == 0 {
		addresses = []string{"127.0.0.1"}
	}
	nonLoopback := false
	for _, address := range addresses {
		ip := net.ParseIP(address)
		if ip == nil || ip.IsUnspecified() {
			return Config{}, fmt.Errorf("listen address must be a specific IP: %q", address)
		}
		if !ip.IsLoopback() {
			nonLoopback = true
		}
	}
	if nonLoopback && len(cidrs) == 0 {
		return Config{}, errors.New("non-loopback listeners require explicit -allow-cidr client restrictions")
	}
	for _, raw := range cidrs {
		_, block, err := net.ParseCIDR(raw)
		if err != nil {
			return Config{}, fmt.Errorf("invalid allow CIDR %q: %w", raw, err)
		}
		c.AllowedCIDRs = append(c.AllowedCIDRs, block)
	}
	if (c.HostapdControlDir == "") != (c.APInterface == "") {
		return Config{}, errors.New("-hostapd-control-dir and -ap-interface must be set together")
	}
	if c.DHCPLeaseFile != "" && c.HostapdControlDir == "" {
		return Config{}, errors.New("-dhcp-lease-file requires AP hostapd configuration")
	}
	if c.DHCPLeaseFile != "" && !strings.HasPrefix(c.DHCPLeaseFile, "/") {
		return Config{}, errors.New("DHCP lease file path must be absolute")
	}
	if c.PolicyFile != "" && !strings.HasPrefix(c.PolicyFile, "/") {
		return Config{}, errors.New("policy file path must be absolute")
	}
	if c.DNSCaptureInterface != "" && !validInterfaceName(c.DNSCaptureInterface) {
		return Config{}, errors.New("invalid DNS capture interface name")
	}
	if c.HostapdControlDir != "" && !strings.HasPrefix(c.HostapdControlDir, "/") {
		return Config{}, errors.New("hostapd control directory must be absolute")
	}
	if c.HostapdCLI == "" || !strings.HasPrefix(c.HostapdCLI, "/") {
		return Config{}, errors.New("hostapd-cli path must be absolute")
	}
	if c.APInterface != "" && !validInterfaceName(c.APInterface) {
		return Config{}, errors.New("invalid AP interface name")
	}
	c.ListenAddresses = addresses
	return c, nil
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

func (c Config) Addresses() []string {
	result := make([]string, 0, len(c.ListenAddresses))
	for _, address := range c.ListenAddresses {
		result = append(result, net.JoinHostPort(address, strconv.Itoa(c.Port)))
	}
	return result
}
