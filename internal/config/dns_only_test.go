package config

import (
	"io"
	"testing"
)

func TestDNSFilterOnly(t *testing.T) {
	args := []string{"-dns-filter-only", "-policy-file", "/tmp/policy.json", "-hostapd-control-dir", "/run/pi-ap", "-ap-interface", "wlan0", "-domain-filter-address", "100.64.66.1:15353", "-domain-filter-cidr", "100.64.66.0/24", "-domain-filter-upstream", "223.5.5.5:53"}
	cfg, err := Parse(args, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.DNSFilterOnly || cfg.EnforceDomains {
		t.Fatal("unexpected mode")
	}
	if _, err := Parse(append(args, "-enforce-domains"), io.Discard); err == nil {
		t.Fatal("conflicting modes accepted")
	}
}
