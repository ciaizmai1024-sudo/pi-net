package linux

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"testing"
)

func TestNFTDNSBatchAndOwnership(t *testing.T) {
	n := &NFTDNSRedirect{Interface: "wlan0", Table: "pinet", Port: 15353, IPv4Prefix: netip.MustParsePrefix("100.64.66.0/24"), IPv6Prefix: netip.MustParsePrefix("fd12:3456:789a::/64")}
	var batch string
	deletes := 0
	n.run = func(_ context.Context, args []string, input []byte) ([]byte, error) {
		if len(input) > 0 {
			if strings.HasPrefix(string(input), "delete") {
				deletes++
			} else {
				batch = string(input)
			}
			return nil, nil
		}
		return json.Marshal(map[string]any{"nftables": []any{map[string]any{"table": map[string]any{"family": "inet", "name": "pinet", "comment": n.owner, "handle": 42}}}})
	}
	if err := n.Apply(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"create table inet pinet", "ip saddr 100.64.66.0/24", "ip6 saddr fd12:3456:789a::/64", "meta l4proto { tcp, udp }"} {
		if !strings.Contains(batch, s) {
			t.Fatalf("missing %q: %s", s, batch)
		}
	}
	if err := n.Apply(context.Background()); err == nil {
		t.Fatal("repeat apply must refuse")
	}
	if err := n.Close(); err != nil {
		t.Fatal(err)
	}
	if err := n.Close(); err != nil {
		t.Fatal(err)
	}
	if deletes != 1 {
		t.Fatalf("deletes %d", deletes)
	}
}
func TestNFTDNSRejectsForeignOwnership(t *testing.T) {
	n := &NFTDNSRedirect{Interface: "wlan0", Table: "pinet", Port: 15353, IPv4Prefix: netip.MustParsePrefix("100.64.66.0/24")}
	deleted := false
	n.run = func(_ context.Context, _ []string, b []byte) ([]byte, error) {
		if len(b) > 0 {
			if strings.HasPrefix(string(b), "delete") {
				deleted = true
			}
			return nil, nil
		}
		return []byte(`{"nftables":[{"table":{"family":"inet","name":"pinet","comment":"foreign"}}]}`), nil
	}
	if err := n.Apply(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := n.Close(); err == nil || deleted {
		t.Fatal("must refuse foreign table")
	}
}
func TestNFTDNSFailedTransactionDoesNotAcquireOwnership(t *testing.T) {
	n := &NFTDNSRedirect{Interface: "wlan0", Table: "pinet", Port: 15353, IPv4Prefix: netip.MustParsePrefix("100.64.66.0/24"), run: func(context.Context, []string, []byte) ([]byte, error) { return nil, errors.New("failure") }}
	if err := n.Apply(context.Background()); err == nil {
		t.Fatal("expected failure")
	}
	if n.owner != "" {
		t.Fatal("unexpected ownership")
	}
	if err := n.Close(); err != nil {
		t.Fatal(err)
	}
}
