package media

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"pinet/internal/telemetry"
)

func TestReadClientRejectsNonLoopbackSources(t *testing.T) {
	for _, base := range []string{"", "https://127.0.0.1:18080", "http://100.90.178.23:18080", "http://192.168.1.1:80",
		"http://[2001:db8::1]:80", "http://", "ftp://127.0.0.1", "http://unresolved.invalid:80"} {
		c, err := newReadClient("dns", base)
		if base == "" {
			if c != nil || err != nil {
				t.Fatalf("empty base must disable the source, got %v %v", c, err)
			}
			continue
		}
		if err == nil {
			t.Fatalf("base %q must be rejected", base)
		}
	}
	for _, base := range []string{"http://127.0.0.1:18080", "http://localhost:18080", "http://[::1]:18080"} {
		c, err := newReadClient("dns", base)
		if err != nil || c == nil {
			t.Fatalf("loopback base %q rejected: %v", base, err)
		}
	}
}

func newTestSources(t *testing.T, dnsHandler, tlsHandler http.HandlerFunc) (*httptest.Server, *httptest.Server) {
	t.Helper()
	dnsSrv := httptest.NewServer(dnsHandler)
	tlsSrv := httptest.NewServer(tlsHandler)
	t.Cleanup(func() { dnsSrv.Close(); tlsSrv.Close() })
	return dnsSrv, tlsSrv
}

func TestCorrelatorFeedsAttributionFromBothServices(t *testing.T) {
	fixed := time.Now().UTC()
	dnsBody := []DNSQuery{{Timestamp: fixed.Add(-2 * time.Minute), ClientIP: "10.79.0.2", Domain: "iot102.music.126.net",
		Type: "A", ResponseCode: ptr("NOERROR"), ResolvedIPs: []DNSAnswerIP{{IP: "100.64.66.80", TTL: 300}}}}
	dnsSrv, tlsSrv := newTestSources(t,
		func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/api/dns/queries" {
				http.Error(w, "unexpected path "+r.URL.Path, http.StatusNotFound)
				return
			}
			_ = json.NewEncoder(w).Encode(dnsBody)
		},
		func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/api/tls/flows" {
				http.Error(w, "unexpected path "+r.URL.Path, http.StatusNotFound)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"total": 7, "flows": []telemetry.TLSFlowEvent{
				{Timestamp: fixed.Add(-time.Minute), ClientIP: "10.79.0.2", DestinationIP: "100.64.66.81",
					SNI: "openapi.music.163.com", ParseStatus: "sni_visible"},
				{Timestamp: fixed.Add(-90 * time.Second), ClientIP: "10.79.0.2", DestinationIP: "100.64.66.82",
					SNI: "outer.example-cloud.net", ParseStatus: "ech_offered_outer_sni_only", ECHPresent: true},
			}})
		})
	c, err := NewCorrelator(dnsSrv.URL, tlsSrv.URL)
	if err != nil {
		t.Fatal(err)
	}
	a := NewAttributor()
	c.refresh(a)
	status := c.Snapshot()
	if len(status) != 2 {
		t.Fatalf("sources %+v", status)
	}
	for _, s := range status {
		if !s.Available || s.LastError != "" || s.Fetched == 0 {
			t.Fatalf("source not healthy: %+v", s)
		}
	}
	if status[1].Truncated != true {
		t.Fatalf("total 7 with 2 flows returned must be reported as truncated: %+v", status[1])
	}
	base := time.Now()
	if got := a.Attribute("10.79.0.2", "100.64.66.80", base); got.Untitled || got.Basis != ProofDNSAnswer {
		t.Fatalf("dns evidence not applied: %+v", got)
	}
	if got := a.Attribute("10.79.0.2", "100.64.66.81", base); got.Basis != ProofTLSSNI || !got.Evidence[0].Observed {
		t.Fatalf("tls sni not applied: %+v", got)
	}
	if got := a.Attribute("10.79.0.2", "100.64.66.82", base); got.Basis != ProofTLSOuter || !got.Evidence[0].Inferred {
		t.Fatalf("ech outer name not marked as inference: %+v", got)
	}
	// A second pass must not re-feed the same TLS flows.
	before := a.Snapshot()["tls_sni_records"].(int)
	c.refresh(a)
	if after := a.Snapshot()["tls_sni_records"].(int); after != before {
		t.Fatalf("tls flows re-fed: %d -> %d", before, after)
	}
}

func TestCorrelatorReportsUnavailableSourcesSeparatelyFromEmptyOnes(t *testing.T) {
	var fail atomic.Bool
	dnsSrv, tlsSrv := newTestSources(t,
		func(w http.ResponseWriter, r *http.Request) {
			if fail.Load() {
				http.Error(w, "database busy", http.StatusServiceUnavailable)
				return
			}
			_ = json.NewEncoder(w).Encode([]DNSQuery{})
		},
		func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]any{"flows": []any{}})
		})
	c, err := NewCorrelator(dnsSrv.URL, tlsSrv.URL)
	if err != nil {
		t.Fatal(err)
	}
	a := NewAttributor()
	c.refresh(a)
	st := c.Snapshot()[0]
	if !st.Available || st.Fetched != 0 || st.Usable != 0 || st.LastError != "" {
		t.Fatalf("empty-but-healthy source misreported: %+v", st)
	}
	fail.Store(true)
	c.refresh(a)
	st = c.Snapshot()[0]
	if st.Available || st.LastError == "" {
		t.Fatalf("failed source must be reported unavailable: %+v", st)
	}
	if st.LastOKAt.IsZero() {
		t.Fatal("previous success must stay visible")
	}

	// A disabled source is still listed, so a report cannot claim full coverage.
	c2, err := NewCorrelator("", tlsSrv.URL)
	if err != nil {
		t.Fatal(err)
	}
	if c2.Enabled() == false {
		t.Fatal("tls source should still be enabled")
	}
	for _, s := range c2.Snapshot() {
		if s.Name == "dns" && s.Configured {
			t.Fatalf("disabled dns source reported configured: %+v", s)
		}
	}
	if c3, err := NewCorrelator("http://100.90.178.23:18080", ""); err == nil || c3 != nil {
		t.Fatalf("LAN dns source accepted: %v %v", c3, err)
	}
}

func TestCorrelatorRejectsGarbageAndCapsLargeResponses(t *testing.T) {
	dnsSrv, tlsSrv := newTestSources(t,
		func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("<html>gateway login</html>")) },
		func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(strings.Repeat("x", MaxResponseBytes+1024)))
		})
	c, err := NewCorrelator(dnsSrv.URL, tlsSrv.URL)
	if err != nil {
		t.Fatal(err)
	}
	c.refresh(NewAttributor())
	for _, s := range c.Snapshot() {
		if s.Available {
			t.Fatalf("garbage response treated as healthy: %+v", s)
		}
		if s.LastError == "" {
			t.Fatalf("no error recorded for %+v", s)
		}
	}
}

func TestFeedDNSSeperatesQueriesFromAnswers(t *testing.T) {
	a := NewAttributor()
	queries, answers := FeedDNS(a, []DNSQuery{
		{Timestamp: time.Now(), ClientIP: "10.79.0.2", Domain: "a.example"},
		{Timestamp: time.Now(), ClientIP: "10.79.0.2", Domain: "b.example", ResolvedIPs: []DNSAnswerIP{{IP: "100.64.66.5", TTL: 60}}},
		{Timestamp: time.Now(), ClientIP: "10.79.0.2", Domain: "", ResolvedIPs: []DNSAnswerIP{{IP: "100.64.66.6", TTL: 60}}},
	})
	if queries != 2 || answers != 1 {
		t.Fatalf("queries=%d answers=%d", queries, answers)
	}
	if got := a.Attribute("10.79.0.2", "100.64.66.5", time.Now()); got.Basis != ProofDNSAnswer {
		t.Fatalf("answered domain %+v", got)
	}
	// An answer with no domain cannot name the address. Only the two client
	// queries remain, and those are unbound context, not naming evidence.
	got := a.Attribute("10.79.0.2", "100.64.66.6", time.Now())
	if got.Untitled {
		t.Fatalf("queries should remain visible as context: %+v", got)
	}
	for _, e := range got.Evidence {
		if e.Bound || e.Proof != ProofDNSQuery {
			t.Fatalf("query evidence must stay unbound: %+v", e)
		}
	}
	// Unbound evidence must not name traffic in the ledger either.
	l := NewTrafficLedger()
	l.Add(got, 0, 0, 0, 100, 0, 0, true, "200", true)
	rows := l.Domains()
	if len(rows) != 1 || rows[0].Domain != UnknownDomain {
		t.Fatalf("unbound evidence renamed traffic: %+v", rows)
	}
}

func TestFeedTLSStatuses(t *testing.T) {
	a := NewAttributor()
	now := time.Now()
	visible, inference := FeedTLS(a, []telemetry.TLSFlowEvent{
		{Timestamp: now, ClientIP: "10.79.0.2", DestinationIP: "1.1.1.1", SNI: "real.example", ParseStatus: "sni_visible"},
		{Timestamp: now, ClientIP: "10.79.0.2", DestinationIP: "1.1.1.2", SNI: "outer.example", ParseStatus: "ech_offered_outer_sni_only"},
		{Timestamp: now, ClientIP: "10.79.0.2", DestinationIP: "1.1.1.3", SNI: "weird.example", ParseStatus: "sni_truncated"},
		{Timestamp: now, ClientIP: "10.79.0.2", DestinationIP: "1.1.1.4", SNI: "", ParseStatus: "sni_missing"},
	})
	if visible != 1 || inference != 2 {
		t.Fatalf("visible=%d inference=%d", visible, inference)
	}
	if got := a.Attribute("10.79.0.2", "1.1.1.3", now.Add(time.Second)); got.Basis != ProofTLSOuter {
		t.Fatalf("an unusual parse status must not be presented as a confirmed name: %+v", got)
	}
	if got := a.Attribute("10.79.0.2", "1.1.1.4", now.Add(time.Second)); !got.Untitled {
		t.Fatalf("missing SNI must stay unknown: %+v", got)
	}
}

func TestCorrelatorRunStopsWithContext(t *testing.T) {
	var hits atomic.Int64
	dnsSrv, tlsSrv := newTestSources(t,
		func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			_ = json.NewEncoder(w).Encode([]DNSQuery{})
		},
		func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]any{"flows": []any{}})
		})
	c, err := NewCorrelator(dnsSrv.URL, tlsSrv.URL)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { c.Run(ctx, 50*time.Millisecond, NewAttributor()); close(done) }()
	// Run enforces a one second floor so the gateway is not hammered.
	time.Sleep(1300 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("correlator did not stop with the context")
	}
	if hits.Load() < 2 {
		t.Fatalf("correlator never polled: %d", hits.Load())
	}
}

func ptr(s string) *string { return &s }
