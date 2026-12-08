package api

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"pinet/internal/clients"
)

type fakeClientProvider struct {
	rows  []clients.Client
	err   error
	calls atomic.Int32
}

func (f *fakeClientProvider) Clients(context.Context) ([]clients.Client, error) {
	f.calls.Add(1)
	return f.rows, f.err
}
func TestClientsEndpointAndCache(t *testing.T) {
	rssi := -42
	provider := &fakeClientProvider{rows: []clients.Client{{MAC: "02:11:22:33:44:55", RSSI: &rssi}}}
	h := NewHandlerWithTelemetry(nil, nil, provider, nil)
	for i := 0; i < 2; i++ {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/clients", nil))
		if w.Code != 200 || !strings.Contains(w.Body.String(), `"rssi_dbm":-42`) {
			t.Fatalf("%d %s", w.Code, w.Body.String())
		}
	}
	if provider.calls.Load() != 1 {
		t.Fatalf("provider calls=%d", provider.calls.Load())
	}
}
func TestClientsErrorSanitized(t *testing.T) {
	h := NewHandlerWithTelemetry(nil, nil, &fakeClientProvider{err: errors.New("private socket path")}, nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/clients", nil))
	if w.Code != http.StatusServiceUnavailable || strings.Contains(w.Body.String(), "private") {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
}
