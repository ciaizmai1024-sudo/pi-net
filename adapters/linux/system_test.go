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
