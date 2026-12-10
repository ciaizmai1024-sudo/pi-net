package telemetry

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

type batchSink struct {
	mu    sync.Mutex
	count int
	fail  bool
}

func (s *batchSink) InsertTLSBatch(_ context.Context, e []TLSFlowEvent, _ time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fail {
		return errors.New("unavailable")
	}
	s.count += len(e)
	return nil
}
func TestTLSWriterOverflowAndDrain(t *testing.T) {
	s := &batchSink{}
	w := NewTLSWriter(s, 2, time.Hour)
	if !w.Submit(TLSFlowEvent{ID: "1"}) || !w.Submit(TLSFlowEvent{ID: "2"}) || w.Submit(TLSFlowEvent{ID: "3"}) {
		t.Fatal("bounded queue failed")
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { w.Run(ctx); close(done) }()
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("drain timeout")
	}
	if w.Dropped.Load() != 1 || w.Written.Load() != 2 || s.count != 2 {
		t.Fatalf("dropped %d written %d count %d", w.Dropped.Load(), w.Written.Load(), s.count)
	}
}
