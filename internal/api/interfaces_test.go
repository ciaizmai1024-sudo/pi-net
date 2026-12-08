package api

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"pinet/internal/network"
)

type fakeInterfaces struct {
	values []network.Interface
	err    error
}

func (f fakeInterfaces) Interfaces(context.Context) ([]network.Interface, error) {
	return f.values, f.err
}

func TestInterfacesEndpoint(t *testing.T) {
	h := NewHandlerWithProviders(fakeInterfaces{values: []network.Interface{{Name: "eth-test", Up: true, RxBytes: 12}}}, nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/interfaces", nil))
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"rx_bytes":12`) {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
}
func TestInterfacesFailureIsSanitized(t *testing.T) {
	h := NewHandlerWithProviders(fakeInterfaces{err: errors.New("/secret/path error")}, nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/interfaces", nil))
	if w.Code != http.StatusServiceUnavailable || strings.Contains(w.Body.String(), "secret") {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
}
