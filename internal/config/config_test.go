package config

import (
	"io"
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
