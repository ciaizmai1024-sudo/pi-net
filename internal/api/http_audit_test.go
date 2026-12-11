package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"pinet/adapters/sqlite"
	"pinet/internal/telemetry"
)

func TestHTTPAuditLoopbackAndRealSQLite(t *testing.T) {
	s, err := sqlite.Open(context.Background(), filepath.Join(t.TempDir(), "http.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	status := 206
	e := telemetry.HTTPAuditEvent{ID: strings.Repeat("a", 32), Timestamp: time.Now(), ClientIP: "192.0.2.10", DestinationIP: "192.0.2.20", SourcePort: 1234, DestinationPort: 80, Interface: "test0", Method: "GET", Host: "media.example", TargetHMAC: strings.Repeat("b", 64), PathClass: "unknown", Range: "bytes=0-", Status: &status, Completion: "complete", RequestResponseStatus: "paired", FlowID: strings.Repeat("c", 32), CaptureSource: "test"}
	if err = s.InsertHTTPBatch(context.Background(), []telemetry.HTTPAuditEvent{e}, time.Now().Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	stats := func() map[string]any {
		return map[string]any{"capture_configured": false, "collector_running": nil, "queue_dropped": nil, "sqlite_write_latency_ms": nil}
	}
	h := WithHTTPAudit(http.NotFoundHandler(), s, stats)
	r := httptest.NewRequest("GET", "/api/http/flows?status=206&range_only=true", nil)
	r.RemoteAddr = "127.0.0.1:1234"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	var result struct {
		Total int                        `json:"total"`
		Flows []telemetry.HTTPAuditEvent `json:"flows"`
	}
	if err = json.Unmarshal(w.Body.Bytes(), &result); err != nil || w.Code != 200 || result.Total != 1 || len(result.Flows) != 1 {
		t.Fatalf("%d %s %v", w.Code, w.Body, err)
	}
	if result.Flows[0].RequestResponseStatus != "paired" || result.Flows[0].FlowID == "" {
		t.Fatalf("correlation fields missing: %+v", result.Flows[0])
	}
	r = httptest.NewRequest("GET", "/api/http/stats", nil)
	r.RemoteAddr = "127.0.0.1:1234"
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	var stat map[string]any
	if err = json.Unmarshal(w.Body.Bytes(), &stat); err != nil || w.Code != 200 {
		t.Fatalf("%d %s %v", w.Code, w.Body, err)
	}
	for _, k := range []string{"collector_running", "queue_dropped", "sqlite_write_latency_ms"} {
		if v, ok := stat[k]; !ok || v != nil {
			t.Fatalf("%s must report unavailable, got %#v", k, stat[k])
		}
	}
	if stat["capture_configured"] != false {
		t.Fatalf("capture state wrong: %#v", stat)
	}
	r = httptest.NewRequest("GET", "/api/http/flows", nil)
	r.RemoteAddr = "192.0.2.50:1234"
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 403 {
		t.Fatalf("remote status %d", w.Code)
	}
}
