package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"pinet/internal/dns"
)

type dashboardDNSProvider struct{ available bool }

func (p *dashboardDNSProvider) Available() bool                              { return p.available }
func (p *dashboardDNSProvider) Queries(context.Context) ([]dns.Query, error) { return nil, nil }

func TestDashboardReflectsRuntimeDNSAvailability(t *testing.T) {
	provider := &dashboardDNSProvider{}
	handler := NewHandlerWithAllTelemetry(nil, nil, nil, nil, provider, nil)
	request := func() string {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/dashboard", nil))
		var d Dashboard
		if err := json.Unmarshal(w.Body.Bytes(), &d); err != nil {
			t.Fatal(err)
		}
		return d.Capabilities["dns"]
	}
	if status := request(); status != "unavailable" {
		t.Fatalf("status=%s", status)
	}
	provider.available = true
	if status := request(); status != "available" {
		t.Fatalf("status=%s", status)
	}
}

func TestDashboardReportsUnavailableInsteadOfInventingTelemetry(t *testing.T) {
	w := httptest.NewRecorder()
	NewHandler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/dashboard", nil))
	if w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("status=%d headers=%v", w.Code, w.Header())
	}
	var d Dashboard
	if err := json.Unmarshal(w.Body.Bytes(), &d); err != nil {
		t.Fatal(err)
	}
	if d.Status != "not_ready" || d.Capabilities["clients"] != "unavailable" || d.Capabilities["firewall"] != "read_only_not_connected" || d.Capabilities["policy"] != "not_configured" {
		t.Fatalf("unexpected dashboard: %+v", d)
	}
}
