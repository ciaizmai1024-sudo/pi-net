package sqlite

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"pinet/internal/telemetry"
)

// Process termination exercises SQLite journal recovery, not physical power loss.
func TestTLSProcessKillRecovery(t *testing.T) {
	if path := os.Getenv("PINET_TLS_KILL_TEST_DB"); path != "" {
		s, err := Open(context.Background(), path)
		if err != nil {
			os.Exit(11)
		}
		now := time.Now()
		for i := 0; ; i++ {
			e := telemetry.TLSFlowEvent{ID: fmt.Sprintf("%032x", i), Timestamp: now, ClientIP: "192.0.2.1", DestinationIP: "192.0.2.2", ParseStatus: "incomplete"}
			if s.InsertTLSBatch(context.Background(), []telemetry.TLSFlowEvent{e}, now.Add(-time.Hour)) != nil {
				os.Exit(12)
			}
			if i == 0 {
				if os.WriteFile(path+".ready", []byte("ready"), 0600) != nil {
					os.Exit(13)
				}
			}
		}
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "test.db")
	cmd := exec.Command(os.Args[0], "-test.run=^TestTLSProcessKillRecovery$")
	cmd.Env = append(os.Environ(), "PINET_TLS_KILL_TEST_DB="+path)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	deadline := time.Now().Add(10 * time.Second)
	for {
		if _, err := os.Stat(path + ".ready"); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("child did not commit within deadline")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = cmd.Wait()
	s, err := Open(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	var result string
	if err = s.db.QueryRow(`PRAGMA integrity_check`).Scan(&result); err != nil || strings.ToLower(result) != "ok" {
		t.Fatalf("integrity=%q err=%v", result, err)
	}
	var n int
	if err = s.db.QueryRow(`SELECT count(*) FROM tls_events`).Scan(&n); err != nil || n < 1 {
		t.Fatalf("count=%d err=%v", n, err)
	}
}
