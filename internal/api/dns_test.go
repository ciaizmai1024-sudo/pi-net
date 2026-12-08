package api

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"pinet/internal/dns"
)

type fakeDNSProvider struct {
	queries []dns.Query
	err     error
}

func (f fakeDNSProvider) Queries(context.Context) ([]dns.Query, error) { return f.queries, f.err }
func TestDNSQueryEndpoint(t *testing.T) {
	code := "NOERROR"
	latency := 1.25
	h := NewHandlerWithAllTelemetry(nil, nil, nil, nil, fakeDNSProvider{queries: []dns.Query{{Timestamp: time.Unix(1, 0), ClientIP: "100.64.66.20", Domain: "example.org", Type: "A", ResponseCode: &code, LatencyMS: &latency}}}, nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/dns/queries", nil))
	if w.Code != 200 || !strings.Contains(w.Body.String(), "example.org") || !strings.Contains(w.Body.String(), `"response_code":"NOERROR"`) || !strings.Contains(w.Body.String(), `"latency_ms":1.25`) {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
}
func TestDNSQueryEndpointSanitizesError(t *testing.T) {
	h := NewHandlerWithAllTelemetry(nil, nil, nil, nil, fakeDNSProvider{err: errors.New("secret packet data")}, nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/dns/queries", nil))
	if w.Code != http.StatusServiceUnavailable || strings.Contains(w.Body.String(), "secret") {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
}
