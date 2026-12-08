package api

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"pinet/internal/storage"
)

type fakeMetrics struct {
	rows  []storage.MetricSample
	err   error
	since time.Time
	limit int
}

func (f *fakeMetrics) InsertMetric(context.Context, storage.MetricSample) error { return nil }
func (f *fakeMetrics) MetricsSince(_ context.Context, since time.Time, limit int) ([]storage.MetricSample, error) {
	f.since = since
	f.limit = limit
	return f.rows, f.err
}
func TestHistoryAPIValidatesRangeAndReturnsRows(t *testing.T) {
	cpu := 12.5
	store := &fakeMetrics{rows: []storage.MetricSample{{Timestamp: time.Unix(1, 0), CPUUsagePercent: &cpu}}}
	h := NewHandlerWithHistory(nil, nil, nil, nil, nil, store, nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/history?range=1h", nil))
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"cpu_usage_percent":12.5`) || store.limit != 12000 || time.Since(store.since) > time.Hour+time.Minute {
		t.Fatalf("%d %s since=%v limit=%d", w.Code, w.Body.String(), store.since, store.limit)
	}
	bad := httptest.NewRecorder()
	h.ServeHTTP(bad, httptest.NewRequest(http.MethodGet, "/api/history?range=all", nil))
	if bad.Code != 400 {
		t.Fatalf("bad range status %d", bad.Code)
	}
}
func TestHistoryAPISanitizesErrors(t *testing.T) {
	h := NewHandlerWithHistory(nil, nil, nil, nil, nil, &fakeMetrics{err: errors.New("private db path")}, nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/history?range=24h", nil))
	if w.Code != http.StatusServiceUnavailable || strings.Contains(w.Body.String(), "private") {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
}
