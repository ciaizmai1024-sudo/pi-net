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

func TestTLSAuditLoopbackAndFilters(t *testing.T) {
	s, e := sqlite.Open(context.Background(), filepath.Join(t.TempDir(), "t.db"))
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	e = s.InsertTLSBatch(context.Background(), []telemetry.TLSFlowEvent{{ID: "12345678901234567890123456789012", Timestamp: time.Now(), ClientIP: "192.0.2.1", SNI: "audit.example", ALPNOffered: []string{"h2"}}}, time.Now().Add(-time.Hour))
	if e != nil {
		t.Fatal(e)
	}
	h := WithTLSAudit(http.NotFoundHandler(), s, func() map[string]any { return map[string]any{} })
	for _, tt := range []struct {
		remote, path string
		status       int
		contains     string
	}{{"203.0.113.1:10", "/api/tls/flows", 403, ""}, {"127.0.0.1:10", "/api/tls/flows?alpn=h2", 200, "audit.example"}, {"127.0.0.1:10", "/api/tls/flows?ech=invalid", 400, ""}, {"127.0.0.1:10", "/api/tls/flows/12345678901234567890123456789012", 200, "audit.example"}} {
		r := httptest.NewRequest("GET", tt.path, nil)
		r.RemoteAddr = tt.remote
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != tt.status || !strings.Contains(w.Body.String(), tt.contains) {
			t.Fatalf("%s: %d %s", tt.path, w.Code, w.Body.String())
		}
	}
}
