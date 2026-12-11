package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"pinet/adapters/sqlite"
	"pinet/internal/telemetry"
	"strings"
	"testing"
	"time"
)

func TestHTTPAuditLoopbackAndRealSQLite(t *testing.T) {
	s, err := sqlite.Open(context.Background(), filepath.Join(t.TempDir(), "http.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	status := 206
	e := telemetry.HTTPAuditEvent{ID: strings.Repeat("a", 32), Timestamp: time.Now(), ClientIP: "192.0.2.10", DestinationIP: "192.0.2.20", SourcePort: 1234, DestinationPort: 80, Interface: "test0", Method: "GET", Host: "media.example", TargetHMAC: strings.Repeat("b", 64), PathClass: "unknown", Range: "bytes=0-", Status: &status, Completion: "unknown"}
	if err = s.InsertHTTPBatch(context.Background(), []telemetry.HTTPAuditEvent{e}, time.Now().Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	h := WithHTTPAudit(http.NotFoundHandler(), s)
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
	r.RemoteAddr = "192.0.2.50:1234"
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 403 {
		t.Fatalf("remote status %d", w.Code)
	}
}
