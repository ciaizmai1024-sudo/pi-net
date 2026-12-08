package api

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"pinet/internal/connections"
)

type fakeConnectionProvider struct {
	rows  []connections.Connection
	err   error
	calls atomic.Int32
}

func (f *fakeConnectionProvider) Connections(context.Context) ([]connections.Connection, error) {
	f.calls.Add(1)
	return f.rows, f.err
}
func TestConnectionsEndpointAndCache(t *testing.T) {
	provider := &fakeConnectionProvider{rows: []connections.Connection{{ClientIP: "100.64.66.20", DestinationIP: "203.0.113.9", Protocol: "TCP", DestinationPort: 443, State: "ESTABLISHED", UploadBytes: 12, DownloadBytes: 34}}}
	h := NewHandlerWithFullTelemetry(nil, nil, nil, provider, nil)
	for i := 0; i < 2; i++ {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/connections", nil))
		if w.Code != 200 || !strings.Contains(w.Body.String(), `"upload_bytes":12`) {
			t.Fatalf("%d %s", w.Code, w.Body.String())
		}
	}
	if provider.calls.Load() != 1 {
		t.Fatalf("calls=%d", provider.calls.Load())
	}
}
func TestConnectionsErrorSanitized(t *testing.T) {
	provider := &fakeConnectionProvider{err: errors.New("private netlink details")}
	h := NewHandlerWithFullTelemetry(nil, nil, nil, provider, nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/connections", nil))
	if w.Code != http.StatusServiceUnavailable || strings.Contains(w.Body.String(), "private") {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
}
