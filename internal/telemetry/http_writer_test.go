package telemetry

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

type httpBatchSink struct {
	mu     sync.Mutex
	events int
	fail   int
	calls  int
}

func (s *httpBatchSink) InsertHTTPBatch(_ context.Context, e []HTTPAuditEvent, _ time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls++
	if s.fail > 0 {
		s.fail--
		return errors.New("database busy")
	}
	s.events += len(e)
	return nil
}
func (s *httpBatchSink) PruneHTTP(context.Context, time.Time) error { return nil }

func eventFixture() HTTPAuditEvent {
	return HTTPAuditEvent{ID: strings.Repeat("a", 32), Timestamp: time.Now(), Host: "x.test", Method: "GET"}
}

func TestHTTPWriterOverflowDrainAndFailureCounting(t *testing.T) {
	sink := &httpBatchSink{fail: 1}
	w := NewHTTPWriter(sink, 2, 128, time.Hour)
	if w == nil {
		t.Fatal("writer unavailable")
	}
	if !w.Submit(eventFixture()) || !w.Submit(eventFixture()) || w.Submit(eventFixture()) {
		t.Fatal("bounded queue failed")
	}
	if w.QueueMax() != 2 {
		t.Fatalf("max depth %d", w.QueueMax())
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { w.Run(ctx); close(done) }()
	// Let the periodic batch attempt the first write, which the sink fails.
	time.Sleep(1200 * time.Millisecond)
	if !w.Submit(eventFixture()) || !w.Submit(eventFixture()) {
		t.Fatal("queue unusable after a failed batch")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("drain timeout")
	}
	if w.Dropped.Load() != 1 || w.Written.Load() != 2 || sink.events != 2 || sink.calls != 2 || w.WriteErrs.Load() != 2 || w.Batches.Load() != 2 {
		// one failed batch (2 events) and one recovered batch (2 events)
		t.Fatalf("dropped %d written %d write_errors %d batches %d sink %d calls %d", w.Dropped.Load(), w.Written.Load(), w.WriteErrs.Load(), w.Batches.Load(), sink.events, sink.calls)
	}
	p50, p95, p99 := w.Latency()
	if p50 == nil || p95 == nil || p99 == nil {
		t.Fatal("latency unavailable after writes")
	}
	w2 := NewHTTPWriter(&httpBatchSink{}, 1, 128, time.Hour)
	if p, _, _ := w2.Latency(); p != nil {
		t.Fatal("latency reported without writes")
	}
	if NewHTTPWriter(nil, 1, 128, time.Hour) != nil || NewHTTPWriter(sink, 0, 128, time.Hour) != nil {
		t.Fatal("invalid writer bounds accepted")
	}
}
