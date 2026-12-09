package config

import (
	"io"
	"testing"
)

func TestDomainFilterSingleClient(t *testing.T) {
	args := []string{"-enforce-domains", "-policy-file", "/tmp/policy.json", "-hostapd-control-dir", "/run/pi-ap", "-ap-interface", "wlan0", "-domain-filter-address", "100.64.66.1:15353", "-domain-filter-cidr", "100.64.66.0/24", "-domain-filter-upstream", "223.5.5.5:53"}
	for _, tc := range []struct {
		ip string
		ok bool
	}{{"100.64.66.87", true}, {"100.64.66.1", false}, {"100.64.67.2", false}, {"::1", false}} {
		_, err := Parse(append(append([]string{}, args...), "-domain-filter-client-ip", tc.ip), io.Discard)
		if (err == nil) != tc.ok {
			t.Errorf("%s: %v", tc.ip, err)
		}
	}
}
