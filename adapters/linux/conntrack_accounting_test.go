package linux

import (
	"os"
	"path/filepath"
	"testing"
)

func TestConntrackAccountingEnableAndRestore(t *testing.T) {
	p := filepath.Join(t.TempDir(), "acct")
	if err := os.WriteFile(p, []byte("0\n"), 0600); err != nil {
		t.Fatal(err)
	}
	a := ConntrackAccounting{Path: p}
	if err := a.Start(); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(p)
	if string(b) != "1\n" {
		t.Fatalf("enabled=%q", b)
	}
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	b, _ = os.ReadFile(p)
	if string(b) != "0\n" {
		t.Fatalf("restored=%q", b)
	}
}
func TestConntrackAccountingDoesNotClobberExternalChange(t *testing.T) {
	p := filepath.Join(t.TempDir(), "acct")
	_ = os.WriteFile(p, []byte("0\n"), 0600)
	a := ConntrackAccounting{Path: p}
	if err := a.Start(); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(p, []byte("0\n"), 0600)
	if err := a.Close(); err == nil {
		t.Fatal("expected external-change error")
	}
}
