package linux

import (
	"os"
	"path/filepath"
	"testing"
)

func TestReadCPU(t *testing.T) {
	p := filepath.Join(t.TempDir(), "stat")
	if err := os.WriteFile(p, []byte("cpu  10 2 3 40 5 6 7 8 99\ncpu0 1 0 0 4\n"), 0600); err != nil {
		t.Fatal(err)
	}
	c, err := readCPU(p)
	if err != nil {
		t.Fatal(err)
	}
	if c.User != 10 || c.Idle != 40 || c.IOWait != 5 || c.Steal != 8 {
		t.Fatalf("%+v", c)
	}
}
func TestReadCPUMalformed(t *testing.T) {
	p := filepath.Join(t.TempDir(), "stat")
	_ = os.WriteFile(p, []byte("cpu 1 2\n"), 0600)
	if _, err := readCPU(p); err == nil {
		t.Fatal("accepted malformed cpu")
	}
}
func TestReadCPUTemperature(t *testing.T) {
	root := t.TempDir()
	zone := filepath.Join(root, "thermal_zone0")
	if err := os.Mkdir(zone, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(zone, "type"), []byte("cpu-thermal\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(zone, "temp"), []byte("51540\n"), 0600); err != nil {
		t.Fatal(err)
	}
	got := readCPUTemperature(root)
	if got == nil || *got < 51.539 || *got > 51.541 {
		t.Fatalf("temperature %v", got)
	}
	if got := readCPUTemperature(t.TempDir()); got != nil {
		t.Fatalf("expected unavailable sensor, got %v", *got)
	}
}

func TestReadCoreVoltage(t *testing.T) {
	binary := filepath.Join(t.TempDir(), "vcgencmd")
	if err := os.WriteFile(binary, []byte("#!/bin/sh\nprintf 'volt=1.3000V\\n'\n"), 0700); err != nil {
		t.Fatal(err)
	}
	got := readCoreVoltage(t.Context(), binary)
	if got == nil || *got < 1.299 || *got > 1.301 {
		t.Fatalf("voltage %v", got)
	}
	bad := filepath.Join(t.TempDir(), "badcmd")
	if err := os.WriteFile(bad, []byte("#!/bin/sh\nprintf 'volt=999V\\n'\n"), 0700); err != nil {
		t.Fatal(err)
	}
	if got := readCoreVoltage(t.Context(), bad); got != nil {
		t.Fatalf("accepted invalid voltage %v", *got)
	}
}

func TestReadNominalSupplyVoltage(t *testing.T) {
	root := t.TempDir()
	reg := filepath.Join(root, "regulator.3")
	if err := os.Mkdir(reg, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(reg, "name"), []byte("5v0\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(reg, "microvolts"), []byte("5000000\n"), 0600); err != nil {
		t.Fatal(err)
	}
	got := readNominalSupplyVoltage(root)
	if got == nil || *got != 5 {
		t.Fatalf("nominal voltage %v", got)
	}
	if got := readNominalSupplyVoltage(t.TempDir()); got != nil {
		t.Fatalf("expected missing regulator, got %v", *got)
	}
}

func TestReadUndervoltage(t *testing.T) {
	binary := filepath.Join(t.TempDir(), "vcgencmd")
	if err := os.WriteFile(binary, []byte("#!/bin/sh\nprintf 'throttled=0x50001\\n'\n"), 0700); err != nil {
		t.Fatal(err)
	}
	now, history := readUndervoltage(t.Context(), binary)
	if now == nil || !*now || history == nil || !*history {
		t.Fatalf("undervoltage now=%v history=%v", now, history)
	}
}

func TestParseThrottled(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		want uint64
		ok   bool
	}{{"throttled=0x0", 0, true}, {"throttled=0x50005", 0x50005, true}, {"throttled=broken", 0, false}} {
		got, err := parseThrottled(tc.raw)
		if (err == nil) != tc.ok || err == nil && got != tc.want {
			t.Errorf("%q -> %x, %v", tc.raw, got, err)
		}
	}
}

func TestReadMemory(t *testing.T) {
	p := filepath.Join(t.TempDir(), "meminfo")
	data := "MemTotal: 1000 kB\nMemFree: 100 kB\nMemAvailable: 400 kB\nBuffers: 50 kB\nCached: 150 kB\n"
	if err := os.WriteFile(p, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	total, avail, err := readMemory(p)
	if err != nil {
		t.Fatal(err)
	}
	if total != 1024000 || avail != 409600 {
		t.Fatalf("%d %d", total, avail)
	}
}
func TestReadMemoryFallback(t *testing.T) {
	p := filepath.Join(t.TempDir(), "meminfo")
	_ = os.WriteFile(p, []byte("MemTotal: 1000 kB\nMemFree: 100 kB\nBuffers: 50 kB\nCached: 150 kB\n"), 0600)
	_, avail, err := readMemory(p)
	if err != nil || avail != 307200 {
		t.Fatalf("%d %v", avail, err)
	}
}
