package telemetry

import (
	"context"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

// HTTPBatchStore must persist each batch atomically. No packet payload is stored.
type HTTPBatchStore interface {
	InsertHTTPBatch(context.Context, []HTTPAuditEvent, time.Time) error
	PruneHTTP(context.Context, time.Time) error
}

// HTTPWriter decouples capture from SQLite. Submit never blocks the capture
// loop; a full queue drops the newest event and counts it.
type HTTPWriter struct {
	store     HTTPBatchStore
	queue     chan HTTPAuditEvent
	retention time.Duration
	batchSize int
	Dropped   atomic.Uint64
	Written   atomic.Uint64
	WriteErrs atomic.Uint64
	PruneErrs atomic.Uint64
	Batches   atomic.Uint64
	maxDepth  int
	latMu     sync.Mutex
	latencies []float64
}

// batchSize bounds the in-memory batch before it is handed to SQLite.
func NewHTTPWriter(store HTTPBatchStore, capacity, batchSize int, retention time.Duration) *HTTPWriter {
	if store == nil || capacity < 1 || batchSize < 1 || batchSize > 512 || retention <= 0 {
		return nil
	}
	return &HTTPWriter{store: store, queue: make(chan HTTPAuditEvent, capacity), retention: retention, batchSize: batchSize}
}
func (w *HTTPWriter) Submit(e HTTPAuditEvent) bool {
	select {
	case w.queue <- e:
		if n := len(w.queue); n > w.maxDepth {
			w.maxDepth = n
		}
		return true
	default:
		w.Dropped.Add(1)
		return false
	}
}
func (w *HTTPWriter) QueueLength() int { return len(w.queue) }
func (w *HTTPWriter) QueueMax() int    { return w.maxDepth }

func (w *HTTPWriter) recordLatency(d time.Duration) {
	w.latMu.Lock()
	defer w.latMu.Unlock()
	w.latencies = append(w.latencies, d.Seconds()*1000)
	if len(w.latencies) > 4096 {
		w.latencies = append(w.latencies[:0], w.latencies[len(w.latencies)-4096:]...)
	}
}

// Latency returns P50/P95/P99 batch write times in milliseconds, or nil when
// no batch has been attempted yet. It never reports 0 for "unknown".
func (w *HTTPWriter) Latency() (p50, p95, p99 any) {
	w.latMu.Lock()
	defer w.latMu.Unlock()
	if len(w.latencies) == 0 {
		return nil, nil, nil
	}
	v := append([]float64(nil), w.latencies...)
	sort.Float64s(v)
	at := func(q float64) any {
		i := int(q * float64(len(v)-1))
		return v[i]
	}
	return at(0.50), at(0.95), at(0.99)
}

// Run drains queued events on cancellation with a bounded write deadline.
// Capture must be stopped before cancellation to prevent late sends.
func (w *HTTPWriter) Run(ctx context.Context) {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	prune := time.NewTicker(time.Hour)
	defer prune.Stop()
	batch := make([]HTTPAuditEvent, 0, w.batchSize)
	flush := func() {
		if len(batch) == 0 {
			return
		}
		c, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		start := time.Now()
		err := w.store.InsertHTTPBatch(c, batch, time.Now().Add(-w.retention))
		elapsed := time.Since(start)
		cancel()
		w.recordLatency(elapsed)
		w.Batches.Add(1)
		if err != nil {
			w.WriteErrs.Add(uint64(len(batch)))
		} else {
			w.Written.Add(uint64(len(batch)))
		}
		batch = batch[:0]
	}
	for {
		select {
		case e := <-w.queue:
			batch = append(batch, e)
			if len(batch) >= cap(batch) {
				flush()
			}
		case <-t.C:
			flush()
		case <-prune.C:
			c, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			if err := w.store.PruneHTTP(c, time.Now().Add(-w.retention)); err != nil {
				w.PruneErrs.Add(1)
			}
			cancel()
		case <-ctx.Done():
			for {
				select {
				case e := <-w.queue:
					batch = append(batch, e)
					if len(batch) >= cap(batch) {
						flush()
					}
				default:
					flush()
					return
				}
			}
		}
	}
}
