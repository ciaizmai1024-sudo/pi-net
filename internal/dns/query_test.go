package dns

import (
	"context"
	"testing"
	"time"
)

func TestRingCorrelatesDNSResponseToNewestMatchingQuery(t *testing.T) {
	ring := NewRing(3)
	start := time.Now().UTC()
	q := Query{Timestamp: start, ClientIP: "100.64.66.20", ClientPort: 53000, ResolverIP: "100.64.66.1", ID: 42, Domain: "a.example"}
	ring.Record(q)
	q.Timestamp = start.Add(time.Millisecond)
	q.Domain = "b.example"
	ring.Record(q)
	end := start.Add(25 * time.Millisecond)
	if !ring.RecordResponse(42, q.ClientIP, q.ClientPort, q.ResolverIP, "NXDOMAIN", 0, nil, end) {
		t.Fatal("response not correlated")
	}
	rows, err := ring.Queries(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if rows[0].ResponseCode != nil || rows[1].ResponseCode == nil || *rows[1].ResponseCode != "NXDOMAIN" || rows[1].AnswerCount == nil || *rows[1].AnswerCount != 0 || rows[1].LatencyMS == nil || *rows[1].LatencyMS < 23 || *rows[1].LatencyMS > 25 {
		t.Fatalf("%+v", rows)
	}
	if ring.RecordResponse(42, "100.64.66.99", q.ClientPort, q.ResolverIP, "NOERROR", 1, nil, end) {
		t.Fatal("unmatched client correlated")
	}
}
func TestRingDomainAssociationIsClientScopedAndTTLBounded(t *testing.T) {
	ring := NewRing(4)
	now := time.Now().UTC()
	ring.Record(Query{Timestamp: now, ClientIP: "100.64.66.20", ResolverIP: "100.64.66.1", ClientPort: 53000, ID: 8, Domain: "example.org"})
	responseAt := now.Add(20 * time.Millisecond)
	if !ring.RecordResponse(8, "100.64.66.20", 53000, "100.64.66.1", "NOERROR", 1, []AnswerIP{{IP: "203.0.113.9", TTL: 1}}, responseAt) {
		t.Fatal("query response not matched")
	}
	if domain, ok := ring.DomainFor("100.64.66.20", "203.0.113.9", responseAt.Add(500*time.Millisecond)); !ok || domain != "example.org" {
		t.Fatalf("%q %v", domain, ok)
	}
	for _, client := range []string{"100.64.66.21", "100.64.66.20"} {
		at := responseAt.Add(2 * time.Second)
		if client == "100.64.66.20" {
			if domain, ok := ring.DomainFor(client, "203.0.113.9", at); ok {
				t.Fatalf("expired mapping %s", domain)
			}
		} else if _, ok := ring.DomainFor(client, "203.0.113.9", responseAt); ok {
			t.Fatal("cross-client mapping")
		}
	}
}
func TestRingDomainAssociationRejectsAmbiguousSharedAddress(t *testing.T) {
	ring := NewRing(4)
	now := time.Now().UTC()
	for i, domain := range []string{"one.example", "two.example"} {
		port := uint16(53000 + i)
		ring.Record(Query{Timestamp: now, ClientIP: "100.64.66.20", ResolverIP: "100.64.66.1", ClientPort: port, ID: uint16(i + 1), Domain: domain})
		if !ring.RecordResponse(uint16(i+1), "100.64.66.20", port, "100.64.66.1", "NOERROR", 1, []AnswerIP{{IP: "203.0.113.9", TTL: 60}}, now.Add(time.Millisecond)) {
			t.Fatal("response not correlated")
		}
	}
	if domain, ok := ring.DomainFor("100.64.66.20", "203.0.113.9", now.Add(time.Second)); ok {
		t.Fatalf("ambiguous IP attributed to %q", domain)
	}
}
func TestRingResponseCorrelationRespectsCapacityAndCancellation(t *testing.T) {
	ring := NewRing(1)
	now := time.Now()
	ring.Record(Query{Timestamp: now, ClientIP: "192.0.2.1", ResolverIP: "192.0.2.53", ClientPort: 1000, ID: 7})
	ring.Record(Query{Timestamp: now, ClientIP: "192.0.2.2", ResolverIP: "192.0.2.53", ClientPort: 1001, ID: 8})
	if ring.RecordResponse(7, "192.0.2.1", 1000, "192.0.2.53", "NOERROR", 0, nil, now.Add(time.Millisecond)) {
		t.Fatal("evicted query correlated")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := ring.Queries(ctx); err == nil {
		t.Fatal("canceled query accepted")
	}
}
