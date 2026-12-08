package api

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"pinet/internal/system"
)

type fakeSystem struct {
	value system.Snapshot
	err   error
	calls atomic.Int32
}

func (f *fakeSystem) Snapshot(context.Context) (system.Snapshot, error) {
	f.calls.Add(1)
	return f.value, f.err
}
func TestSystemEndpoint(t *testing.T) {
	h := NewHandlerWithSystemAndInterfaces(&fakeSystem{value: system.Snapshot{Hostname: "test", CPUs: 4}}, nil, nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/system", nil))
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"cpus":4`) {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
}
func TestSystemSnapshotCached(t *testing.T) {
	provider := &fakeSystem{value: system.Snapshot{Hostname: "test"}}
	h := NewHandlerWithSystemAndInterfaces(provider, nil, nil)
	for i := 0; i < 2; i++ {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/system", nil))
		if w.Code != http.StatusOK {
			t.Fatal(w.Code)
		}
	}
	if provider.calls.Load() != 1 {
		t.Fatalf("called %d times", provider.calls.Load())
	}
}

func TestSystemEndpointSanitizesError(t *testing.T) {
	h := NewHandlerWithSystemAndInterfaces(&fakeSystem{err: errors.New("private /path")}, nil, nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/system", nil))
	if w.Code != http.StatusServiceUnavailable || strings.Contains(w.Body.String(), "private") {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
}
