package linux

import (
	"context"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// Run only inside a disposable network namespace; never point this at a live host.
func TestNFTDNSIntegration(t *testing.T) {
	if os.Getenv("PINET_NFT_DISPOSABLE_NETNS") != "1" {
		t.Skip("requires disposable network namespace and CAP_NET_ADMIN")
	}
	n := &NFTDNSRedirect{Interface: "wlan0", Table: "pinet_test", Port: 15353, IPv4Prefix: netip.MustParsePrefix("100.64.66.0/24"), IPv6Prefix: netip.MustParsePrefix("fd12:3456:789a::/64")}
	if err := n.Apply(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := n.Close(); err != nil {
			t.Error(err)
		}
	}()
	other := &NFTDNSRedirect{Interface: n.Interface, Table: n.Table, Port: n.Port, IPv4Prefix: n.IPv4Prefix}
	if err := other.Apply(context.Background()); err == nil {
		t.Fatal("second instance acquired existing table")
	}
	if err := other.Close(); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("/usr/sbin/nft", "list", "table", "inet", n.Table).CombinedOutput()
	if err != nil {
		t.Fatalf("list table: %v: %s", err, out)
	}
	for _, s := range []string{"100.64.66.0/24", "fd12:3456:789a::/64", "redirect to :15353"} {
		if !strings.Contains(string(out), s) {
			t.Errorf("missing %s", s)
		}
	}
	if err := n.Close(); err != nil {
		t.Fatal(err)
	}
	if err := exec.Command("/usr/sbin/nft", "list", "table", "inet", n.Table).Run(); err == nil {
		t.Fatal("owned table remains")
	}
}
