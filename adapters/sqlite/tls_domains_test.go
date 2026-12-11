package sqlite

import (
	"context"
	"path/filepath"
	"pinet/internal/telemetry"
	"testing"
	"time"
)

func TestTLSDomainsSeparatesOuterAndClients(t *testing.T) {
	ctx := context.Background()
	s, e := Open(ctx, filepath.Join(t.TempDir(), "tls.db"))
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	now := time.Now().UTC()
	events := []telemetry.TLSFlowEvent{{ID: "1", Timestamp: now.Add(-40 * time.Second), SNI: "a.test", ClientIP: "192.0.2.1", DestinationIP: "198.51.100.1", ParseStatus: "sni_visible", ALPNOffered: []string{"h2"}}, {ID: "2", Timestamp: now.Add(-30 * time.Second), SNI: "a.test", ClientIP: "192.0.2.2", DestinationIP: "198.51.100.1", ParseStatus: "sni_visible"}, {ID: "3", Timestamp: now.Add(-20 * time.Second), SNI: "a.test", ClientIP: "192.0.2.1", DestinationIP: "198.51.100.2", ParseStatus: "sni_visible"}, {ID: "4", Timestamp: now.Add(-10 * time.Second), SNI: "a.test", ClientIP: "192.0.2.1", ParseStatus: "ech_offered_outer_sni_only", ECHPresent: true}, {ID: "5", Timestamp: now.Add(-5 * time.Second), SNI: "a.test", ParseStatus: "incomplete"}}
	if e = s.InsertTLSBatch(ctx, events, now.Add(-time.Hour)); e != nil {
		t.Fatal(e)
	}
	v, e := s.TLSDomains(ctx, now.Add(-time.Minute), now, "a.test", "count")
	if e != nil || v.Truncated || len(v.Domains) != 2 {
		t.Fatalf("%+v %v", v, e)
	}
	g := v.Domains[0]
	if g.Handshakes != 3 || g.Visibility != "visible_sni" || g.IntervalCount != 1 || g.IntervalMeanSeconds == nil || *g.IntervalMeanSeconds != 20 || len(g.Destinations) != 2 || len(g.Clients) != 2 || g.ALPN["h2"] != 1 {
		t.Fatalf("%+v", g)
	}
	if v.Domains[1].ECH != 1 || v.Domains[1].Visibility != "outer_sni" {
		t.Fatalf("%+v", v.Domains[1])
	}
}
