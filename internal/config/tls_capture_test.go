package config

import (
	"io"
	"testing"
)

func TestTLSCaptureOptInRequiresExplicitClient(t *testing.T) {
	cfg, err := Parse(nil, io.Discard)
	if err != nil || cfg.TLSCaptureInterface != "" {
		t.Fatalf("default: %+v %v", cfg, err)
	}
	args := []string{"-tls-capture-interface", "veth0", "-tls-capture-client-ip", "192.0.2.1", "-tls-capture-client-mac", "02:00:00:00:00:01", "-tls-capture-port", "443"}
	if _, err := Parse(args, io.Discard); err != nil {
		t.Fatal(err)
	}
	if _, err := Parse([]string{"-tls-capture-interface", "veth0"}, io.Discard); err == nil {
		t.Fatal("accepted missing client filter")
	}
	if _, err := Parse([]string{"-tls-capture-client-ip", "192.0.2.1"}, io.Discard); err == nil {
		t.Fatal("accepted missing interface")
	}
}
