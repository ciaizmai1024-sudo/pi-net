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

func TestTLSDomainsAPIReadOnlyLoopback(t *testing.T) {
	s, err := sqlite.Open(context.Background(), filepath.Join(t.TempDir(), "d.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	now := time.Now()
	if err = s.InsertTLSBatch(context.Background(), []telemetry.TLSFlowEvent{{ID: "1", Timestamp: now.Add(-time.Minute), ClientIP: "192.0.2.1", SNI: "a.test", ParseStatus: "sni_visible"}}, now.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	h := WithTLSAudit(http.NotFoundHandler(), s, func() map[string]any { return map[string]any{} })
	for _, v := range []struct {
		path, remote string
		code         int
		body         string
	}{{"/api/tls/domains?range=1h&search=a.test", "127.0.0.1:1", 200, "a.test"}, {"/api/tls/domains?range=100d", "127.0.0.1:1", 400, ""}, {"/api/tls/domains", "192.0.2.3:1", 403, ""}} {
		r := httptest.NewRequest("GET", v.path, nil)
		r.RemoteAddr = v.remote
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != v.code || !strings.Contains(w.Body.String(), v.body) {
			t.Fatalf("%s => %d %s", v.path, w.Code, w.Body.String())
		}
	}
}
