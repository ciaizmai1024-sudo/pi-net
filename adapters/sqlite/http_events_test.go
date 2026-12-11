package sqlite

import (
	"context"
	"path/filepath"
	"pinet/internal/telemetry"
	"strings"
	"testing"
	"time"
)

func TestHTTPEventsFiltersAndAtomicValidation(t *testing.T) {
	ctx := context.Background()
	s, err := Open(ctx, filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	status := 206
	length := int64(100)
	e := telemetry.HTTPAuditEvent{ID: strings.Repeat("a", 32), Timestamp: time.Now(), ClientIP: "192.0.2.10", DestinationIP: "192.0.2.20", ClientMAC: "02:00:00:00:00:01", SourcePort: 12345, DestinationPort: 80, Interface: "test0", Method: "GET", Host: "media.example", TargetHMAC: strings.Repeat("b", 64), PathClass: "audio_extension", Range: "bytes=0-", Status: &status, ContentRange: "bytes 0-99/100", DeclaredContentLength: &length, Completion: "unknown"}
	if err = s.InsertHTTPBatch(ctx, []telemetry.HTTPAuditEvent{e}, time.Now().Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	rows, total, err := s.HTTPFlowsPage(ctx, HTTPQuery{ClientIP: e.ClientIP, Host: e.Host, Method: "GET", Status: 206, PathClass: e.PathClass, RangeOnly: true, Limit: 10})
	if err != nil || total != 1 || len(rows) != 1 || rows[0].BytesObserved != nil {
		t.Fatalf("%+v %d %v", rows, total, err)
	}
	invalid := e
	invalid.ID = strings.Repeat("c", 32)
	invalid.Range = "bytes=0-;secret"
	valid := e
	valid.ID = strings.Repeat("d", 32)
	if err = s.InsertHTTPBatch(ctx, []telemetry.HTTPAuditEvent{valid, invalid}, time.Now().Add(-time.Hour)); err == nil {
		t.Fatal("invalid range accepted")
	}
	_, total, err = s.HTTPFlowsPage(ctx, HTTPQuery{Limit: 10})
	if err != nil || total != 1 {
		t.Fatalf("%d %v", total, err)
	}
	if err = s.PruneHTTP(ctx, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	_, total, err = s.HTTPFlowsPage(ctx, HTTPQuery{Limit: 10})
	if err != nil || total != 0 {
		t.Fatalf("%d %v", total, err)
	}
}

func TestHTTPStatusCountsHonoursExpiredContext(t *testing.T) {
	ctx := context.Background()
	s, err := Open(ctx, filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	at := time.Now().UTC().Truncate(time.Second)
	status := 200
	events := make([]telemetry.HTTPAuditEvent, 0, 5)
	for i := 0; i < 5; i++ {
		events = append(events, telemetry.HTTPAuditEvent{ID: strings.Repeat(string(rune('a'+i)), 32), Timestamp: at, ClientIP: "192.0.2.10", DestinationIP: "192.0.2.20", ClientMAC: "02:00:00:00:00:01", SourcePort: uint16(12345 + i), DestinationPort: 80, Interface: "test0", Method: "GET", Host: "media.example", TargetHMAC: strings.Repeat("b", 64), PathClass: "unknown", Status: &status, Completion: "complete", RequestResponseStatus: "paired"})
	}
	if err = s.InsertHTTPBatch(ctx, events, at.Add(-24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	expired, cancel := context.WithTimeout(ctx, 0)
	defer cancel()
	time.Sleep(5 * time.Millisecond)
	if _, err = s.HTTPStatusCounts(expired, at.Add(-time.Hour), at.Add(time.Hour)); err == nil {
		t.Fatal("expired context must not be accepted")
	}
	got, err := s.HTTPStatusCounts(ctx, at.Add(-time.Hour), at.Add(time.Hour))
	if err != nil || got.Total != 5 || got.Paired != 5 {
		t.Fatalf("counts after an expired query must still work: %+v %v", got, err)
	}
}
