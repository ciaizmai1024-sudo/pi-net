package linux

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
)

// ConntrackAccounting opt-in enables Linux per-flow byte/packet counters.
// It changes only telemetry accounting, not packet policy or routing. Close
// restores the prior setting only if nobody changed it since Start.
type ConntrackAccounting struct {
	Path    string
	mu      sync.Mutex
	prior   string
	changed bool
}

func (a *ConntrackAccounting) Start() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.Path == "" {
		a.Path = "/proc/sys/net/netfilter/nf_conntrack_acct"
	}
	b, err := os.ReadFile(a.Path)
	if err != nil {
		return fmt.Errorf("read conntrack accounting setting: %w", err)
	}
	value := strings.TrimSpace(string(b))
	if value != "0" && value != "1" {
		return fmt.Errorf("unexpected conntrack accounting value %q", value)
	}
	a.prior = value
	if value == "1" {
		return nil
	}
	if err = os.WriteFile(a.Path, []byte("1\n"), 0644); err != nil {
		return fmt.Errorf("enable conntrack accounting: %w", err)
	}
	a.changed = true
	return nil
}
func (a *ConntrackAccounting) Close() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.changed {
		return nil
	}
	b, err := os.ReadFile(a.Path)
	if err != nil {
		return fmt.Errorf("read conntrack accounting before restore: %w", err)
	}
	if strings.TrimSpace(string(b)) != "1" {
		a.changed = false
		return errors.New("conntrack accounting changed externally; refusing to restore")
	}
	if err = os.WriteFile(a.Path, []byte(a.prior+"\n"), 0644); err != nil {
		return fmt.Errorf("restore conntrack accounting: %w", err)
	}
	a.changed = false
	return nil
}
