package linux

import (
	"context"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestNFTDNSReplacementBetweenInspectionAndDelete(t *testing.T) {
	if os.Getenv("PINET_NFT_DISPOSABLE_NETNS") != "1" {
		t.Skip("requires disposable network namespace")
	}
	n := &NFTDNSRedirect{Interface: "wlan0", Table: "pinet_race_test", Port: 15353, IPv4Prefix: netip.MustParsePrefix("100.64.66.0/24")}
	if err := n.Apply(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer exec.Command("/usr/sbin/nft", "delete", "table", "inet", n.Table).Run()
	n.run = func(ctx context.Context, args []string, input []byte) ([]byte, error) {
		if len(input) > 0 && strings.HasPrefix(string(input), "delete table") {
			cmd := exec.Command("/usr/sbin/nft", "-f", "-")
			cmd.Stdin = strings.NewReader("delete table inet pinet_race_test\ncreate table inet pinet_race_test { comment \"foreign\"; }\n")
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("replace: %v %s", err, out)
			}
		}
		return nftCommand(ctx, args, input)
	}
	if err := n.Close(); err == nil {
		t.Fatal("expected stale handle deletion to fail")
	}
	out, err := exec.Command("/usr/sbin/nft", "list", "table", "inet", n.Table).CombinedOutput()
	if err != nil || !strings.Contains(string(out), "foreign") {
		t.Fatalf("replacement damaged: %v %s", err, out)
	}
}
