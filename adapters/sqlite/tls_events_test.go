package sqlite

import (
	"context"
	"path/filepath"
	"pinet/internal/telemetry"
	"testing"
	"time"
)

func TestTLSMetadataPersistsAndFilters(t *testing.T) {
	ctx := context.Background()
	p := filepath.Join(t.TempDir(), "audit.db")
	s, err := Open(ctx, p)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	event := telemetry.TLSFlowEvent{ID: "one", Timestamp: now, ClientIP: "192.0.2.1", ClientMAC: "02:00:00:00:00:01", DestinationIP: "192.0.2.2", SNI: "audit.example", ParseStatus: "sni_visible"}
	if err = s.InsertTLSBatch(ctx, []telemetry.TLSFlowEvent{event}, now.Add(-7*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(ctx, p)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	rows, err := s.TLSFlows(ctx, TLSQuery{ClientIP: event.ClientIP, SNI: event.SNI, Limit: 10})
	if err != nil || len(rows) != 1 || rows[0].ID != "one" {
		t.Fatalf("%+v %v", rows, err)
	}
	rows, err = s.TLSFlows(ctx, TLSQuery{ClientIP: "192.0.2.9", Limit: 10})
	if err != nil || len(rows) != 0 {
		t.Fatalf("%+v %v", rows, err)
	}
}
