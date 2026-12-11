package telemetry

import (
	"context"
	"sync/atomic"
	"time"
)

// TLSBatchStore must atomically persist each batch. No packet payloads are stored.
type TLSBatchStore interface {
	InsertTLSBatch(context.Context, []TLSFlowEvent, time.Time) error
}

// TLSWriter provides nonblocking capture ingestion and bounded memory.
type TLSWriter struct {
	store       TLSBatchStore
	queue       chan TLSFlowEvent
	retention   time.Duration
	Dropped     atomic.Uint64
	Written     atomic.Uint64
	WriteErrors atomic.Uint64
	PruneErrors atomic.Uint64
}

func NewTLSWriter(store TLSBatchStore, capacity int, retention time.Duration) *TLSWriter {
	if store == nil || capacity < 1 || retention <= 0 {
		return nil
	}
	return &TLSWriter{store: store, queue: make(chan TLSFlowEvent, capacity), retention: retention}
}
func (w *TLSWriter) Submit(e TLSFlowEvent) bool {
	select {
	case w.queue <- e:
		return true
	default:
		w.Dropped.Add(1)
		return false
	}
}
func (w *TLSWriter) QueueLength() int { return len(w.queue) }

// Run drains already queued events on cancellation, with a bounded write
// deadline. Capture must be stopped before cancellation to prevent late sends.
func (w *TLSWriter) Run(ctx context.Context) {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	prune := time.NewTicker(time.Hour)
	defer prune.Stop()
	batch := make([]TLSFlowEvent, 0, 64)
	flush := func() {
		if len(batch) == 0 {
			return
		}
		c, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		err := w.store.InsertTLSBatch(c, batch, time.Now().Add(-w.retention))
		cancel()
		if err != nil {
			w.WriteErrors.Add(uint64(len(batch)))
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
			if s, ok := w.store.(interface {
				PruneTLS(context.Context, time.Time) error
			}); ok {
				c, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				if s.PruneTLS(c, time.Now().Add(-w.retention)) != nil {
					w.PruneErrors.Add(1)
				}
				cancel()
			}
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
