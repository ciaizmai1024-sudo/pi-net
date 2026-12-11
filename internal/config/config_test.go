package config

import (
	"io"
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
	c, err := Parse([]string{"-port", "1234", "-db", "test.db"}, io.Discard)
	if err != nil || len(c.Addresses()) != 1 || c.Addresses()[0] != "127.0.0.1:1234" || c.DatabasePath != "test.db" {
		t.Fatalf("config=%+v err=%v", c, err)
	}
	c, err = Parse(nil, io.Discard)
	if err != nil || c.Port != 8080 {
		t.Fatalf("config=%+v err=%v", c, err)
	}
}
func TestParseAllowsExplicitRestrictedNetworks(t *testing.T) {
	c, err := Parse([]string{"-listen-address", "172.22.22.221", "-listen-address", "100.64.66.1", "-allow-cidr", "172.22.22.0/24", "-allow-cidr", "100.64.66.0/24"}, io.Discard)
	if err != nil || len(c.Addresses()) != 2 || len(c.AllowedCIDRs) != 2 {
		t.Fatalf("config=%+v err=%v", c, err)
	}
}

func TestParseMACEnforcementConfig(t *testing.T) {
	args := []string{"-policy-file", "/tmp/policy.json", "-hostapd-control-dir", "/run/pi-ap", "-ap-interface", "wlan0", "-enforce-mac"}
	c, err := Parse(args, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if !c.EnforceMAC {
		t.Fatalf("MAC enforcement not enabled: %+v", c)
	}
	if _, err := Parse([]string{"-enforce-mac"}, io.Discard); err == nil {
		t.Fatal("accepted MAC enforcement without policy/hostapd")
	}
}

func TestParseDomainEnforcementConfig(t *testing.T) {
	args := []string{"-policy-file", "/tmp/policy.json", "-hostapd-control-dir", "/run/pi-ap", "-ap-interface", "wlan0", "-enforce-domains", "-domain-filter-cidr", "100.64.66.0/24", "-domain-filter-address", "100.64.66.1:15353", "-domain-filter-upstream", "223.5.5.5:53"}
	c, err := Parse(args, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if !c.EnforceDomains || c.DomainFilterAddress != "100.64.66.1:15353" || len(c.DomainFilterUpstreams) != 1 {
		t.Fatalf("unexpected config: %+v", c)
	}
}
func TestParseDomainEnforcementRejectsUnsafeConfig(t *testing.T) {
	base := []string{"-policy-file", "/tmp/policy.json", "-hostapd-control-dir", "/run/pi-ap", "-ap-interface", "wlan0", "-enforce-domains", "-domain-filter-cidr", "100.64.66.0/24", "-domain-filter-upstream", "223.5.5.5:53"}
	for _, extra := range [][]string{{"-domain-filter-address", "0.0.0.0:5353"}, {"-domain-filter-address", "100.64.66.1:53"}, {"-domain-filter-address", "127.0.0.1:5353"}, {"-domain-filter-cidr", "0.0.0.0/0"}, {"-domain-filter-upstream", "resolver.example:53"}, {"-domain-filter-upstream", "100.64.66.1:15353"}} {
		args := append(append([]string(nil), base...), extra...)
		if _, err := Parse(args, io.Discard); err == nil {
			t.Errorf("accepted unsafe config: %v", extra)
		}
	}
	if _, err := Parse([]string{"-enforce-domains", "-hostapd-control-dir", "/run/pi-ap", "-ap-interface", "wlan0", "-domain-filter-cidr", "100.64.66.0/24", "-domain-filter-upstream", "223.5.5.5:53"}, io.Discard); err == nil {
		t.Fatal("accepted enforcement without policy file")
	}
}

func TestParsePolicyFileOptIn(t *testing.T) {
	c, err := Parse([]string{"-policy-file", "/etc/pinet/policy.json"}, io.Discard)
	if err != nil || c.PolicyFile != "/etc/pinet/policy.json" {
		t.Fatalf("%+v %v", c, err)
	}
}

func TestParseDNSCaptureOptIn(t *testing.T) {
	c, err := Parse([]string{"-dns-capture-interface", "wlan0"}, io.Discard)
	if err != nil || c.DNSCaptureInterface != "wlan0" {
		t.Fatalf("%+v %v", c, err)
	}
}

func TestParseHostapdConfig(t *testing.T) {
	c, err := Parse([]string{"-hostapd-control-dir", "/run/pi-ap", "-ap-interface", "wlan0"}, io.Discard)
	if err != nil || c.HostapdControlDir != "/run/pi-ap" || c.APInterface != "wlan0" {
		t.Fatalf("%+v %v", c, err)
	}
}

func TestParseRejectsInvalid(t *testing.T) {
	for _, args := range [][]string{{"-port", "0"}, {"-port", "65536"}, {"-port", "-1"}, {"-listen-address", "0.0.0.0"}, {"-listen-address", "172.22.22.221"}, {"-listen-address", "172.22.22.221", "-allow-cidr", "bad"}, {"-hostapd-control-dir", "/run/pi-ap"}, {"-hostapd-control-dir", "relative", "-ap-interface", "wlan0"}, {"-dhcp-lease-file", "/tmp/leases"}, {"-hostapd-control-dir", "/run/pi-ap", "-ap-interface", "wlan0", "-dhcp-lease-file", "relative"}, {"-dns-capture-interface", "wlan0;foo"}, {"-policy-file", "relative.json"}, {"-hostapd-control-dir", "/run/pi-ap", "-ap-interface", "wlan0;reboot"}, {"extra"}} {
		if _, err := Parse(args, io.Discard); err == nil {
			t.Errorf("accepted %v", args)
		}
	}
}

func TestHTTPCaptureBufferBudgetRejected(t *testing.T) {
	base := []string{"-db", "x.db", "-http-capture-interface", "wlan0", "-http-capture-client-ip", "10.0.0.2",
		"-http-capture-client-mac", "02:00:00:00:00:02", "-http-capture-ports", "80", "-http-audit-key-file", "k"}
	_, err := Parse(append(base, "-http-capture-max-flows", "512", "-http-capture-window-bytes", "16384",
		"-http-capture-history-bytes", "4096", "-http-capture-max-buffer-bytes", "8388608"), io.Discard)
	if err == nil || !strings.Contains(err.Error(), "buffer budget too small") {
		t.Fatalf("budget error missing: %v", err)
	}
	if _, err = Parse(append(base, "-http-capture-max-flows", "256", "-http-capture-window-bytes", "16384",
		"-http-capture-history-bytes", "4096", "-http-capture-max-buffer-bytes", "20971520"), io.Discard); err != nil {
		t.Fatalf("valid budget rejected: %v", err)
	}
}
