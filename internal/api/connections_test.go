package api

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"pinet/internal/connections"
	"pinet/internal/dns"
)

type fakeConnectionProvider struct {
	rows  []connections.Connection
	err   error
	calls atomic.Int32
}

func (f *fakeConnectionProvider) Connections(context.Context) ([]connections.Connection, error) {
	f.calls.Add(1)
	return f.rows, f.err
}

type fakeDomainProvider struct{ domain string }

func (fakeDomainProvider) Queries(context.Context) ([]dns.Query, error) { return nil, nil }
func (p fakeDomainProvider) DomainFor(clientIP, destinationIP string, _ time.Time) (string, bool) {
	return p.domain, clientIP == "100.64.66.20" && destinationIP == "203.0.113.9"
}

func TestConnectionsEndpointAndCache(t *testing.T) {
	provider := &fakeConnectionProvider{rows: []connections.Connection{{ClientIP: "100.64.66.20", DestinationIP: "203.0.113.9", Protocol: "TCP", DestinationPort: 443, State: "ESTABLISHED", UploadBytes: 12, DownloadBytes: 34}}}
	h := NewHandlerWithAllTelemetry(nil, nil, nil, provider, fakeDomainProvider{domain: "example.org"}, nil)
	for i := 0; i < 2; i++ {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/connections", nil))
		if w.Code != 200 || !strings.Contains(w.Body.String(), `"upload_bytes":12`) || !strings.Contains(w.Body.String(), `"domain":"example.org"`) || !strings.Contains(w.Body.String(), `"domain_source":"dns_answer_association"`) {
			t.Fatalf("%d %s", w.Code, w.Body.String())
		}
	}
	if provider.calls.Load() != 1 {
		t.Fatalf("calls=%d", provider.calls.Load())
	}
}
func TestConnectionsErrorSanitized(t *testing.T) {
	provider := &fakeConnectionProvider{err: errors.New("private netlink details")}
	h := NewHandlerWithFullTelemetry(nil, nil, nil, provider, nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/connections", nil))
	if w.Code != http.StatusServiceUnavailable || strings.Contains(w.Body.String(), "private") {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
}
