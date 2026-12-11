package config

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadHTTPAuditKeyRequiresPrivateExistingKey(t *testing.T) {
	dir := t.TempDir()
	if _, err := LoadHTTPAuditKey(""); err == nil {
		t.Fatal("missing path accepted")
	}
	if _, err := LoadHTTPAuditKey(filepath.Join(dir, "absent")); err == nil {
		t.Fatal("missing key file accepted")
	}
	path := filepath.Join(dir, "key")
	if err := os.WriteFile(path, bytes.Repeat([]byte{'k'}, 16), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadHTTPAuditKey(path); err == nil || !strings.Contains(err.Error(), "0700") {
		t.Fatalf("world-readable key accepted: %v", err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadHTTPAuditKey(path); err == nil {
		t.Fatal("short key accepted")
	}
	if err := os.WriteFile(path, append(bytes.Repeat([]byte{'k'}, 40), '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	key, err := LoadHTTPAuditKey(path)
	if err != nil || len(key) != 40 {
		t.Fatalf("%d %v", len(key), err)
	}
}

func TestHTTPCaptureConfigRequiresKeyAndBounds(t *testing.T) {
	base := []string{"-http-capture-interface", "veth0", "-http-capture-client-ip", "10.77.0.2", "-http-capture-client-mac", "02:00:00:00:00:02", "-http-audit-key-file", "/tmp/k"}
	if _, err := Parse(base, os.Stderr); err != nil {
		t.Fatal(err)
	}
	_, err := Parse([]string{"-http-capture-client-ip", "10.77.0.2", "-http-capture-client-mac", "02:00:00:00:00:02"}, os.Stderr)
	if err == nil {
		t.Fatal("client without interface accepted")
	}
	if _, err = Parse([]string{"-http-capture-interface", "veth0", "-http-capture-client-mac", "02:00:00:00:00:02", "-http-audit-key-file", "/tmp/k"}, os.Stderr); err == nil {
		t.Fatal("no client address accepted")
	}
	if _, err = Parse(append(base, "-http-capture-max-flows", "4096"), os.Stderr); err == nil {
		t.Fatal("flow bound ignored")
	}
	if _, err = Parse(append(base, "-http-capture-ports", "80,8080"), os.Stderr); err != nil {
		t.Fatal(err)
	}
	if _, err = Parse(append(base, "-http-capture-ports", "80,0"), os.Stderr); err == nil {
		t.Fatal("zero port accepted")
	}
}
