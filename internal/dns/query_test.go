package dns

import (
	"context"
	"testing"
	"time"
)

func TestRingRetainsNewestInChronologicalOrder(t *testing.T) {
	r := NewRing(2)
	base := time.Unix(100, 0)
	for i := 0; i < 3; i++ {
		r.Record(Query{Timestamp: base.Add(time.Duration(i) * time.Second), Domain: string(rune('a' + i))})
	}
	got, err := r.Queries(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].Domain != "b" || got[1].Domain != "c" {
		t.Fatalf("%+v", got)
	}
}
func TestRingHonorsCanceledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := NewRing(2).Queries(ctx); err == nil {
		t.Fatal("expected context error")
	}
}
