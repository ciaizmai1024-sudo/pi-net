package api

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"pinet/internal/system"
)

type fakeSystem struct {
	value system.Snapshot
	err   error
}

func (f fakeSystem) Snapshot(context.Context) (system.Snapshot, error) { return f.value, f.err }
func TestSystemEndpoint(t *testing.T) {
	h := NewHandlerWithSystemAndInterfaces(fakeSystem{value: system.Snapshot{Hostname: "test", CPUs: 4}}, nil, nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/system", nil))
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"cpus":4`) {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
}
func TestSystemEndpointSanitizesError(t *testing.T) {
	h := NewHandlerWithSystemAndInterfaces(fakeSystem{err: errors.New("private /path")}, nil, nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/system", nil))
	if w.Code != http.StatusServiceUnavailable || strings.Contains(w.Body.String(), "private") {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
}
