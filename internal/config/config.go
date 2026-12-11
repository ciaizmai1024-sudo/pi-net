// Package config parses server configuration while keeping exposure opt-in.
package config

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
)

type Config struct {
	Port                      int
	DatabasePath              string
	ListenAddresses           []string
	AllowedCIDRs              []*net.IPNet
	HostapdControlDir         string
	APInterface               string
	HostapdCLI                string
	DHCPLeaseFile             string
	DNSCaptureInterface       string
	TLSCaptureInterface       string
	TLSCaptureClientIP        string
	TLSCaptureClientMAC       string
	TLSCapturePort            int
	TLSRetentionDays          int
	HTTPCaptureInterface      string
	HTTPCaptureClientIP       string
	HTTPCaptureClientIPv6     string
	HTTPCaptureClientMAC      string
	HTTPCapturePorts          string
	HTTPCaptureMaxFlows       int
	HTTPCaptureWindowBytes    int
	HTTPCaptureHistoryBytes   int
	HTTPCaptureMaxBufferBytes int
	HTTPCaptureIdleSeconds    int
	HTTPCaptureQueueCapacity  int
	HTTPCaptureBatchSize      int
	HTTPCaptureSocketBuffer   int
	HTTPAuditKeyFile          string
	HTTPRetentionDays         int
	ManagementDNSOrigin       string
	ManagementTLSOrigin       string
	ConntrackAccounting       bool
	PolicyFile                string
	EnforceDomains            bool
	DNSFilterOnly             bool
	FirewallBackend           string
	EnforceMAC                bool
	DomainFilterAddress       string
	DomainFilterCIDR          string
	DomainFilterClientIP      string
	DomainFilterUpstreams     []string
}

type listFlag []string

func (l *listFlag) String() string         { return strings.Join(*l, ",") }
func (l *listFlag) Set(value string) error { *l = append(*l, value); return nil }

func Parse(args []string, output io.Writer) (Config, error) {
	var c Config
	var addresses, cidrs, domainUpstreams listFlag
	fs := flag.NewFlagSet("pinet", flag.ContinueOnError)
	fs.SetOutput(output)
	fs.IntVar(&c.Port, "port", 8080, "API port (1–65535)")
	fs.StringVar(&c.DatabasePath, "db", "", "optional SQLite settings database path")
	fs.StringVar(&c.HostapdControlDir, "hostapd-control-dir", "", "hostapd control socket directory; enables AP client inventory")
	fs.StringVar(&c.APInterface, "ap-interface", "", "AP interface name required with -hostapd-control-dir")
	fs.StringVar(&c.HostapdCLI, "hostapd-cli", "/usr/sbin/hostapd_cli", "absolute hostapd_cli executable path")
	fs.StringVar(&c.DHCPLeaseFile, "dhcp-lease-file", "", "optional dnsmasq IPv4 lease file to enrich online AP clients")
	fs.StringVar(&c.DNSCaptureInterface, "dns-capture-interface", "", "opt-in interface for bounded DNS UDP query metadata capture (requires CAP_NET_RAW)")
	fs.StringVar(&c.TLSCaptureInterface, "tls-capture-interface", "", "experimental passive TLS capture interface; empty disables")
	fs.StringVar(&c.TLSCaptureClientIP, "tls-capture-client-ip", "", "single client IP for TLS capture")
	fs.StringVar(&c.TLSCaptureClientMAC, "tls-capture-client-mac", "", "Ethernet source MAC for TLS capture")
	fs.IntVar(&c.TLSCapturePort, "tls-capture-port", 443, "TCP destination port for TLS capture")
	fs.IntVar(&c.TLSRetentionDays, "tls-retention-days", 7, "TLS metadata retention days (1-365)")
	fs.StringVar(&c.HTTPCaptureInterface, "http-capture-interface", "", "opt-in passive HTTP/1 capture interface; empty disables (requires CAP_NET_RAW)")
	fs.StringVar(&c.HTTPCaptureClientIP, "http-capture-client-ip", "", "single client IPv4 for HTTP capture (optional if -http-capture-client-ipv6 is set)")
	fs.StringVar(&c.HTTPCaptureClientIPv6, "http-capture-client-ipv6", "", "single client IPv6 for HTTP capture (optional if -http-capture-client-ip is set)")
	fs.StringVar(&c.HTTPCaptureClientMAC, "http-capture-client-mac", "", "client Ethernet MAC for HTTP capture")
	fs.StringVar(&c.HTTPCapturePorts, "http-capture-ports", "80", "comma separated plaintext HTTP TCP server ports (1-8 ports)")
	fs.IntVar(&c.HTTPCaptureMaxFlows, "http-capture-max-flows", 256, "maximum tracked TCP flows for HTTP capture (1-2048)")
	fs.IntVar(&c.HTTPCaptureWindowBytes, "http-capture-window-bytes", 4096, "per-direction TCP reassembly window in bytes (1-65535)")
	fs.IntVar(&c.HTTPCaptureHistoryBytes, "http-capture-history-bytes", 1024, "per-direction consumed history ring in bytes (0-65535)")
	fs.IntVar(&c.HTTPCaptureMaxBufferBytes, "http-capture-max-buffer-bytes", 8<<20, "aggregate TCP buffer budget in bytes")
	fs.IntVar(&c.HTTPCaptureIdleSeconds, "http-capture-idle-seconds", 30, "HTTP flow idle timeout seconds (1-3600)")
	fs.IntVar(&c.HTTPCaptureSocketBuffer, "http-capture-socket-buffer-bytes", 4<<20, "AF_PACKET receive buffer bytes for HTTP capture (0-67108864; 0 keeps the kernel default)")
	fs.IntVar(&c.HTTPCaptureBatchSize, "http-capture-batch-size", 128, "HTTP audit persistence batch size (1-512)")
	fs.IntVar(&c.HTTPCaptureQueueCapacity, "http-capture-queue-capacity", 1024, "bounded HTTP audit persistence queue capacity (1-8192)")
	fs.StringVar(&c.HTTPAuditKeyFile, "http-audit-key-file", "", "private 0600 HMAC key file for HTTP fingerprints; required when HTTP capture is enabled")
	fs.IntVar(&c.HTTPRetentionDays, "http-retention-days", 7, "HTTP metadata retention days (1-365)")
	fs.StringVar(&c.ManagementDNSOrigin, "management-dns-origin", "", "read-only DNS instance loopback origin, e.g. http://127.0.0.1:18080")
	fs.StringVar(&c.ManagementTLSOrigin, "management-tls-origin", "", "read-only TLS instance loopback origin, e.g. http://127.0.0.1:18081")
	fs.BoolVar(&c.ConntrackAccounting, "conntrack-accounting", false, "opt-in Linux conntrack per-flow byte/packet accounting (temporarily changes a sysctl)")
	fs.StringVar(&c.PolicyFile, "policy-file", "", "optional private JSON AP policy file")
	fs.BoolVar(&c.EnforceDomains, "enforce-domains", false, "enforce domain policies by redirecting AP DNS to PiNet")
	fs.BoolVar(&c.DNSFilterOnly, "dns-filter-only", false, "start DNS filter without installing a redirect (testing)")
	fs.StringVar(&c.FirewallBackend, "firewall-backend", "iptables", "DNS redirect backend: iptables or experimental nft")
	fs.BoolVar(&c.EnforceMAC, "enforce-mac", false, "enforce AP MAC association policy through hostapd ACL")
	fs.StringVar(&c.DomainFilterAddress, "domain-filter-address", "100.64.66.1:15353", "exact AP IP:port for the domain filtering DNS proxy")
	fs.StringVar(&c.DomainFilterCIDR, "domain-filter-cidr", "", "AP client source CIDR to intercept for DNS filtering")
	fs.StringVar(&c.DomainFilterClientIP, "domain-filter-client-ip", "", "optional single IPv4 client to redirect within the AP CIDR")
	fs.Var(&domainUpstreams, "domain-filter-upstream", "upstream DNS server host:port (repeatable)")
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
	if c.EnforceMAC && (c.PolicyFile == "" || c.APInterface == "") {
		return Config{}, errors.New("MAC enforcement requires -policy-file and AP hostapd interface configuration")
	}
	if c.FirewallBackend != "iptables" && c.FirewallBackend != "nft" {
		return Config{}, errors.New("invalid firewall backend")
	}
	if c.EnforceDomains && c.DNSFilterOnly {
		return Config{}, errors.New("-enforce-domains and -dns-filter-only are mutually exclusive")
	}
	if c.EnforceDomains || c.DNSFilterOnly {
		if c.PolicyFile == "" || c.APInterface == "" {
			return Config{}, errors.New("domain enforcement requires -policy-file and AP hostapd interface configuration")
		}
		_, block, err := net.ParseCIDR(c.DomainFilterCIDR)
		if err != nil {
			return Config{}, fmt.Errorf("invalid domain filter client CIDR: %w", err)
		}
		host, portText, err := net.SplitHostPort(c.DomainFilterAddress)
		if err != nil {
			return Config{}, fmt.Errorf("invalid domain filter listen address: %w", err)
		}
		ip := net.ParseIP(host)
		port, portErr := strconv.Atoi(portText)
		ones, bits := block.Mask.Size()
		if ip == nil || ip.IsUnspecified() || !block.Contains(ip) || bits != 32 || ones < 16 || portErr != nil || port < 1024 || port > 65535 || port == 53 {
			return Config{}, fmt.Errorf("domain filter address must be an exact AP IP, use a high port, and belong to an IPv4 client CIDR no broader than /16")
		}
		if c.DomainFilterClientIP != "" {
			client := net.ParseIP(c.DomainFilterClientIP)
			if client == nil || client.To4() == nil || !block.Contains(client) || client.Equal(ip) {
				return Config{}, errors.New("domain filter client IP must be a distinct IPv4 address within the AP CIDR")
			}
		}
		if len(domainUpstreams) == 0 {
			return Config{}, errors.New("domain enforcement requires at least one -domain-filter-upstream")
		}
		for _, upstream := range domainUpstreams {
			h, p, e := net.SplitHostPort(upstream)
			n, pe := strconv.Atoi(p)
			uip := net.ParseIP(h)
			if e != nil || uip == nil || pe != nil || n < 1 || n > 65535 || (uip.Equal(ip) && n == port) {
				return Config{}, fmt.Errorf("invalid or recursive domain filter upstream %q", upstream)
			}
		}
		c.DomainFilterUpstreams = append([]string(nil), domainUpstreams...)
	}
	for _, origin := range []string{c.ManagementDNSOrigin, c.ManagementTLSOrigin} {
		if origin == "" {
			continue
		}
		u, err := url.Parse(origin)
		if err != nil || u.Scheme != "http" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
			return Config{}, errors.New("management origin must be an HTTP loopback origin")
		}
		ip := net.ParseIP(u.Hostname())
		p, err := strconv.Atoi(u.Port())
		if ip == nil || !ip.IsLoopback() || err != nil || p < 1 || p > 65535 {
			return Config{}, errors.New("management origin requires a literal loopback IP and valid port")
		}
	}
	if c.TLSRetentionDays < 1 || c.TLSRetentionDays > 365 {
		return Config{}, errors.New("TLS retention must be 1-365 days")
	}
	if c.TLSCaptureInterface != "" {
		mac, err := net.ParseMAC(c.TLSCaptureClientMAC)
		if !validInterfaceName(c.TLSCaptureInterface) || net.ParseIP(c.TLSCaptureClientIP) == nil || err != nil || len(mac) != 6 || c.TLSCapturePort < 1 || c.TLSCapturePort > 65535 {
			return Config{}, errors.New("TLS capture requires a valid interface, client IP, Ethernet MAC, and TCP port")
		}
	} else if c.TLSCaptureClientIP != "" || c.TLSCaptureClientMAC != "" {
		return Config{}, errors.New("TLS capture client requires an explicit capture interface")
	}
	if c.HTTPRetentionDays < 1 || c.HTTPRetentionDays > 365 {
		return Config{}, errors.New("HTTP retention must be 1-365 days")
	}
	if c.HTTPCaptureInterface != "" {
		mac, err := net.ParseMAC(c.HTTPCaptureClientMAC)
		v4, v6 := net.ParseIP(c.HTTPCaptureClientIP), net.ParseIP(c.HTTPCaptureClientIPv6)
		ports := strings.Split(c.HTTPCapturePorts, ",")
		ok := len(ports) >= 1 && len(ports) <= 8
		for _, x := range ports {
			n, e := strconv.Atoi(strings.TrimSpace(x))
			if e != nil || n < 1 || n > 65535 {
				ok = false
			}
		}
		if !validInterfaceName(c.HTTPCaptureInterface) || err != nil || len(mac) != 6 || (v4 == nil && v6 == nil) || (v4 != nil && v4.To4() == nil && c.HTTPCaptureClientIP != "") || (v6 != nil && v6.To4() != nil && c.HTTPCaptureClientIPv6 != "") || !ok || c.HTTPCaptureMaxFlows < 1 || c.HTTPCaptureMaxFlows > 2048 || c.HTTPCaptureWindowBytes < 1 || c.HTTPCaptureWindowBytes > 65535 || c.HTTPCaptureHistoryBytes < 0 || c.HTTPCaptureHistoryBytes > 65535 || c.HTTPCaptureMaxBufferBytes < 0 || c.HTTPCaptureIdleSeconds < 1 || c.HTTPCaptureIdleSeconds > 3600 || c.HTTPCaptureQueueCapacity < 1 || c.HTTPCaptureQueueCapacity > 8192 || c.HTTPCaptureBatchSize < 1 || c.HTTPCaptureBatchSize > 512 || c.HTTPCaptureSocketBuffer < 0 || c.HTTPCaptureSocketBuffer > 64<<20 || c.HTTPAuditKeyFile == "" {
			return Config{}, errors.New("HTTP capture requires a valid interface, client MAC, one explicit IPv4 or IPv6 client, 1-8 ports, bounded buffer settings and an HMAC key file")
		}
		// Worst case TCP buffering must stay inside the declared budget;
		// otherwise the collector refuses to start with an opaque error.
		if worst := int64(c.HTTPCaptureMaxFlows) * 2 * int64(c.HTTPCaptureWindowBytes*2+c.HTTPCaptureHistoryBytes); c.HTTPCaptureMaxBufferBytes > 0 && worst > int64(c.HTTPCaptureMaxBufferBytes) {
			return Config{}, fmt.Errorf("HTTP capture buffer budget too small: %d flows x 2 directions x (%d window + %d history) = %d bytes exceeds -http-capture-max-buffer-bytes %d", c.HTTPCaptureMaxFlows, c.HTTPCaptureWindowBytes, c.HTTPCaptureHistoryBytes, worst, c.HTTPCaptureMaxBufferBytes)
		}
	} else if c.HTTPCaptureClientIP != "" || c.HTTPCaptureClientIPv6 != "" || c.HTTPCaptureClientMAC != "" || c.HTTPAuditKeyFile != "" {
		return Config{}, errors.New("HTTP capture client and key require an explicit capture interface")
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
