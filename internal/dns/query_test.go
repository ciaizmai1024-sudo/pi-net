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
	if !ring.RecordResponse(42, q.ClientIP, q.ClientPort, q.ResolverIP, "NXDOMAIN", 0, end) {
		t.Fatal("response not correlated")
	}
	rows, err := ring.Queries(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if rows[0].ResponseCode != nil || rows[1].ResponseCode == nil || *rows[1].ResponseCode != "NXDOMAIN" || rows[1].AnswerCount == nil || *rows[1].AnswerCount != 0 || rows[1].LatencyMS == nil || *rows[1].LatencyMS < 23 || *rows[1].LatencyMS > 25 {
		t.Fatalf("%+v", rows)
	}
	if ring.RecordResponse(42, "100.64.66.99", q.ClientPort, q.ResolverIP, "NOERROR", 1, end) {
		t.Fatal("unmatched client correlated")
	}
}
func TestRingResponseCorrelationRespectsCapacityAndCancellation(t *testing.T) {
	ring := NewRing(1)
	now := time.Now()
	ring.Record(Query{Timestamp: now, ClientIP: "192.0.2.1", ResolverIP: "192.0.2.53", ClientPort: 1000, ID: 7})
	ring.Record(Query{Timestamp: now, ClientIP: "192.0.2.2", ResolverIP: "192.0.2.53", ClientPort: 1001, ID: 8})
	if ring.RecordResponse(7, "192.0.2.1", 1000, "192.0.2.53", "NOERROR", 0, now.Add(time.Millisecond)) {
		t.Fatal("evicted query correlated")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := ring.Queries(ctx); err == nil {
		t.Fatal("canceled query accepted")
	}
}
