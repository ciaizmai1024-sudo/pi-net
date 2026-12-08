package api

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"pinet/internal/network"
)

type fakeInterfaces struct {
	values []network.Interface
	err    error
	calls  atomic.Int32
}

func (f *fakeInterfaces) Interfaces(context.Context) ([]network.Interface, error) {
	f.calls.Add(1)
	return f.values, f.err
}

func TestInterfacesEndpoint(t *testing.T) {
	h := NewHandlerWithProviders(&fakeInterfaces{values: []network.Interface{{Name: "eth-test", Up: true, RxBytes: 12}}}, nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/interfaces", nil))
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"rx_bytes":12`) {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
}
func TestInterfacesCachedBriefly(t *testing.T) {
	provider := &fakeInterfaces{values: []network.Interface{}}
	h := NewHandlerWithProviders(provider, nil)
	for i := 0; i < 2; i++ {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/interfaces", nil))
		if w.Code != http.StatusOK {
			t.Fatalf("status %d", w.Code)
		}
	}
	if provider.calls.Load() != 1 {
		t.Fatalf("provider called %d times", provider.calls.Load())
	}
}

func TestInterfacesFailureIsSanitized(t *testing.T) {
	h := NewHandlerWithProviders(&fakeInterfaces{err: errors.New("/secret/path error")}, nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/interfaces", nil))
	if w.Code != http.StatusServiceUnavailable || strings.Contains(w.Body.String(), "secret") {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
}
