package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"pinet/adapters/sqlite"
	"pinet/internal/telemetry"
	"strings"
	"testing"
	"time"
)

func TestTLSSummaryRangeAndLoopback(t *testing.T) {
	s, e := sqlite.Open(context.Background(), filepath.Join(t.TempDir(), "x.db"))
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	now := time.Now()
	e = s.InsertTLSBatch(context.Background(), []telemetry.TLSFlowEvent{{ID: "a", Timestamp: now, SNI: "outer.example", ParseStatus: "ech_offered_outer_sni_only", ECHPresent: true}}, now.Add(-time.Hour))
	if e != nil {
		t.Fatal(e)
	}
	h := WithTLSAudit(http.NotFoundHandler(), s, func() map[string]any { return map[string]any{} })
	path := "/api/tls/stats?start_time=" + now.Add(-time.Hour).UTC().Format(time.RFC3339) + "&end_time=" + now.Add(time.Hour).UTC().Format(time.RFC3339)
	r := httptest.NewRequest("GET", path, nil)
	r.RemoteAddr = "127.0.0.1:1000"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"ech_offered":1`) {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
	r = httptest.NewRequest("GET", "/api/tls/stats?start_time=bad", nil)
	r.RemoteAddr = "127.0.0.1:1"
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 400 {
		t.Fatalf("%d", w.Code)
	}
}
