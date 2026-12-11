package sqlite

import (
	"context"
	"path/filepath"
	"pinet/internal/telemetry"
	"testing"
	"time"
)

func TestTLSSummaryCountsOnlyObservedTerminalEvents(t *testing.T) {
	ctx := context.Background()
	s, err := Open(ctx, filepath.Join(t.TempDir(), "x.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	now := time.Now()
	events := []telemetry.TLSFlowEvent{{ID: "a", Timestamp: now, SNI: "outer.example", ParseStatus: "ech_offered_outer_sni_only", ECHPresent: true}, {ID: "b", Timestamp: now, ParseStatus: "sni_missing"}, {ID: "c", Timestamp: now, ParseStatus: "incomplete"}, {ID: "d", Timestamp: now.Add(-48 * time.Hour), SNI: "old.example", ParseStatus: "sni_visible"}}
	if err = s.InsertTLSBatch(ctx, events, now.Add(-7*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	got, err := s.TLSSummary(ctx, now.Add(-time.Hour), now.Add(time.Hour))
	if err != nil || got.Events != 3 || got.Parsed != 2 || got.VisibleSNI != 1 || got.ECHOffered != 1 {
		t.Fatalf("%+v %v", got, err)
	}
}
