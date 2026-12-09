package linux

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// NFTDNSRedirect exclusively creates an inet table. Existing tables are never
// adopted or overwritten. It is not wired into production until lifecycle,
// IPv6 listeners and conflict detection have been tested end to end.
type NFTDNSRedirect struct {
	Interface  string
	IPv4Prefix netip.Prefix
	IPv6Prefix netip.Prefix
	Port       uint16
	Table      string
	run        func(context.Context, []string, []byte) ([]byte, error)
	mu         sync.Mutex
	owner      string
}

var nftIdent = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]{0,31}$`)
var nftIface = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,15}$`)

func nftCommand(ctx context.Context, args []string, input []byte) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/sbin/nft", args...)
	cmd.Stdin = bytes.NewReader(input)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("nft: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return out, nil
}

func (n *NFTDNSRedirect) validate() error {
	if !nftIdent.MatchString(n.Table) || !nftIface.MatchString(n.Interface) || n.Port < 1024 {
		return errors.New("invalid nft table, interface or listener port")
	}
	if !n.IPv4Prefix.IsValid() && !n.IPv6Prefix.IsValid() {
		return errors.New("at least one client prefix is required")
	}
	if n.IPv4Prefix.IsValid() && (!n.IPv4Prefix.Addr().Is4() || n.IPv4Prefix.Bits() < 16) {
		return errors.New("IPv4 prefix must be at least /16")
	}
	if n.IPv6Prefix.IsValid() && (!n.IPv6Prefix.Addr().Is6() || n.IPv6Prefix.Addr().Is4In6() || n.IPv6Prefix.Bits() < 48) {
		return errors.New("IPv6 prefix must be at least /48")
	}
	return nil
}

func (n *NFTDNSRedirect) Apply(ctx context.Context) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if err := n.validate(); err != nil {
		return err
	}
	if n.owner != "" {
		return errors.New("nft redirect already applied")
	}
	if n.run == nil {
		n.run = nftCommand
	}
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		return err
	}
	owner := "pinet-" + hex.EncodeToString(random[:])
	// The single batch is all-or-nothing. create fails if the table exists.
	var b strings.Builder
	fmt.Fprintf(&b, "create table inet %s { comment %s; }\n", n.Table, strconv.Quote(owner))
	fmt.Fprintf(&b, "add chain inet %s prerouting { type nat hook prerouting priority dstnat - 5; policy accept; }\n", n.Table)
	for _, p := range []netip.Prefix{n.IPv4Prefix, n.IPv6Prefix} {
		if !p.IsValid() {
			continue
		}
		family := "ip"
		if p.Addr().Is6() {
			family = "ip6"
		}
		fmt.Fprintf(&b, "add rule inet %s prerouting iifname %s %s saddr %s meta l4proto { tcp, udp } th dport 53 redirect to :%d\n", n.Table, strconv.Quote(n.Interface), family, p.Masked(), n.Port)
	}
	if _, err := n.run(ctx, []string{"-f", "-"}, []byte(b.String())); err != nil {
		return err
	}
	n.owner = owner
	return nil
}

func (n *NFTDNSRedirect) Close() error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.owner == "" {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := n.run(ctx, []string{"-j", "list", "table", "inet", n.Table}, nil)
	if err != nil {
		return fmt.Errorf("inspect owned nft table: %w", err)
	}
	var parsed struct {
		NFTables []struct {
			Table *struct {
				Family  string `json:"family"`
				Name    string `json:"name"`
				Comment string `json:"comment"`
				Handle  uint64 `json:"handle"`
			} `json:"table"`
		} `json:"nftables"`
	}
	if err = json.Unmarshal(out, &parsed); err != nil {
		return fmt.Errorf("parse nft table: %w", err)
	}
	var handle uint64
	for _, obj := range parsed.NFTables {
		if t := obj.Table; t != nil && t.Family == "inet" && t.Name == n.Table && t.Comment == n.owner {
			handle = t.Handle
		}
	}
	if handle == 0 {
		return errors.New("nft table ownership changed; refusing deletion")
	}
	if _, err = n.run(ctx, []string{"-f", "-"}, []byte(fmt.Sprintf("delete table inet handle %d\n", handle))); err != nil {
		return err
	}
	n.owner = ""
	return nil
}
