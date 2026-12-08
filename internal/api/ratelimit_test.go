package api

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestRateLimiterLimitsPerSourceAndWindow(t *testing.T) {
	limiter := NewRateLimiter(2, time.Minute, 8)
	now := time.Unix(1000, 0)
	limiter.now = func() time.Time { return now }
	h := limiter.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	for i := 0; i < 2; i++ {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, "/api/health", nil)
		r.RemoteAddr = "172.22.22.10:1234"
		h.ServeHTTP(w, r)
		if w.Code != http.StatusNoContent {
			t.Fatalf("request %d status %d", i, w.Code)
		}
	}
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/api/health", nil)
	r.RemoteAddr = "172.22.22.10:9999"
	h.ServeHTTP(w, r)
	if w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") == "" {
		t.Fatalf("status %d headers %v", w.Code, w.Header())
	}
	other := httptest.NewRecorder()
	r = httptest.NewRequest(http.MethodGet, "/api/health", nil)
	r.RemoteAddr = "172.22.22.11:1234"
	h.ServeHTTP(other, r)
	if other.Code != http.StatusNoContent {
		t.Fatalf("other client status %d", other.Code)
	}
	now = now.Add(time.Minute)
	again := httptest.NewRecorder()
	r = httptest.NewRequest(http.MethodGet, "/api/health", nil)
	r.RemoteAddr = "172.22.22.10:1234"
	h.ServeHTTP(again, r)
	if again.Code != http.StatusNoContent {
		t.Fatalf("new window status %d", again.Code)
	}
}
func TestRateLimiterBoundsClientStateAndSkipsStatic(t *testing.T) {
	limiter := NewRateLimiter(1, time.Hour, 1)
	h := limiter.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) }))
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.RemoteAddr = "10.0.0.1:1"
	h.ServeHTTP(w, r)
	if w.Code != 200 {
		t.Fatal(w.Code)
	}
	for _, ip := range []string{"10.0.0.1:1", "10.0.0.2:1", "10.0.0.3:1"} {
		w = httptest.NewRecorder()
		r = httptest.NewRequest(http.MethodGet, "/api/health", nil)
		r.RemoteAddr = ip
		h.ServeHTTP(w, r)
	}
	if len(limiter.windows) > 1 {
		t.Fatalf("unbounded client state %d", len(limiter.windows))
	}
}
