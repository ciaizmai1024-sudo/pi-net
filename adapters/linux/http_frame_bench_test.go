package linux

import (
	"net/netip"
	"strings"
	"testing"
)

// BenchmarkParseHTTPFrameThroughput measures the Ethernet/IP/TCP parse cost per
// observed MTU-sized segment. Every audio body segment pays this, so it is a
// first-order term in the AF_PACKET receive path.
func BenchmarkParseHTTPFrameThroughput(b *testing.B) {
	client, mac := netip.MustParseAddr("10.77.0.2"), []byte{2, 0, 0, 0, 0, 2}
	body := strings.Repeat("x", 1448)
	up := httpTestFrame([]byte{2, 0, 0, 0, 0, 9}, mac, "10.77.0.2", "10.77.0.9", 5555, 18088, 0x10, 100, body)
	down := httpTestFrame(mac, []byte{2, 0, 0, 0, 0, 9}, "10.77.0.9", "10.77.0.2", 18088, 5555, 0x10, 500, body)
	b.SetBytes(int64(2 * len(body)))
	for range b.N {
		if _, ok := ParseHTTPFrame(up, client, netip.Addr{}, mac); !ok {
			b.Fatal("upstream frame rejected")
		}
		if _, ok := ParseHTTPFrame(down, client, netip.Addr{}, mac); !ok {
			b.Fatal("downstream frame rejected")
		}
	}
}
