package media

import (
	"strings"
	"testing"
	"time"
)

func TestAttributionPrefersObservedHTTPHostOverDNSInference(t *testing.T) {
	a := NewAttributor()
	base := time.Now().UTC()
	a.AddDNSQuery("10.79.0.2", "iot102.music.126.net", base)
	a.AddDNSAnswer("10.79.0.2", "iot102.music.126.net", "100.64.66.80", 300*time.Second, base)
	a.AddHTTPHost("10.79.0.2", "100.64.66.80", "iot102.music.126.net:80", base.Add(time.Second))
	got := a.Attribute("10.79.0.2", "100.64.66.80", base.Add(2*time.Second))
	if got.Untitled || got.Basis != ProofHTTPHost {
		t.Fatalf("basis %q untitled=%v", got.Basis, got.Untitled)
	}
	if len(got.Evidence) != 1 {
		t.Fatalf("evidence must dedupe by name: %+v", got.Evidence)
	}
	e := got.Evidence[0]
	if !e.Observed || e.Inferred || e.Proof != ProofHTTPHost {
		t.Fatalf("host evidence mislabelled %+v", e)
	}
}

func TestAttributionDNSInferenceExpiresWithTTL(t *testing.T) {
	a := NewAttributor()
	base := time.Now().UTC()
	a.AddDNSAnswer("10.79.0.2", "p1.music.126.net", "100.64.66.81", 120*time.Second, base)
	if got := a.Attribute("10.79.0.2", "100.64.66.81", base.Add(60*time.Second)); got.Untitled || got.Basis != ProofDNSAnswer {
		t.Fatalf("inside TTL: %+v", got)
	} else {
		e := got.Evidence[0]
		if e.Observed || !e.Inferred || e.TTLSeconds != 120 {
			t.Fatalf("dns evidence mislabelled %+v", e)
		}
	}
	got := a.Attribute("10.79.0.2", "100.64.66.81", base.Add(30*time.Minute))
	if !got.Untitled || got.Basis != ProofUnknown {
		t.Fatalf("expired answer still used: %+v", got)
	}
	// An answer observed after the flow cannot explain that flow.
	if got := a.Attribute("10.79.0.2", "100.64.66.81", base.Add(-time.Second)); !got.Untitled {
		t.Fatalf("future answer used: %+v", got)
	}
	// A huge TTL is capped, not trusted verbatim.
	// A seven day TTL is capped to the trusted window: the answer is usable at
	// 29 minutes and never at 31, and the reported TTL says the capped value.
	a2 := NewAttributor()
	a2.AddDNSAnswer("fd00::20", "slow.example", "fd00::8", 7*24*time.Hour, base)
	if got := a2.Attribute("fd00::20", "fd00::8", base.Add(29*time.Minute)); got.Untitled {
		t.Fatal("capped window should still cover 29 minutes")
	} else if got.Evidence[0].TTLSeconds != int(maxDNSWindow/time.Second) {
		t.Fatalf("ttl not capped: %+v", got.Evidence[0])
	}
	if got := a2.Attribute("fd00::20", "fd00::8", base.Add(35*time.Minute)); !got.Untitled {
		t.Fatalf("window not capped at 30 minutes: %+v", got)
	}
}

func TestAttributionSharedAddressIsNotClaimedAsUnique(t *testing.T) {
	a := NewAttributor()
	base := time.Now().UTC()
	a.AddDNSAnswer("10.79.0.2", "iot102.music.126.net", "100.64.66.90", 300*time.Second, base)
	a.AddDNSAnswer("10.79.0.2", "iot201.music.126.net", "100.64.66.90", 300*time.Second, base)
	got := a.Attribute("10.79.0.2", "100.64.66.90", base.Add(time.Minute))
	if !got.SharedIP || len(got.Evidence) != 2 {
		t.Fatalf("shared address handling %+v", got)
	}
	for _, e := range got.Evidence {
		if !e.SharedIP || !e.Inferred || !strings.Contains(e.Caveat, "shared address resolved for multiple names") {
			t.Fatalf("shared DNS evidence not diluted: %+v", e)
		}
	}
	// An observed Host header on the same address keeps its strength even when
	// the address is shared.
	a.AddHTTPHost("10.79.0.2", "100.64.66.90", "iot102.music.126.net", base.Add(2*time.Minute))
	got = a.Attribute("10.79.0.2", "100.64.66.90", base.Add(3*time.Minute))
	if got.Basis != ProofHTTPHost || got.Evidence[0].SharedIP {
		t.Fatalf("observed evidence diluted by a shared address: %+v", got.Evidence[0])
	}
	if !got.SharedIP {
		t.Fatal("address must still be reported as shared")
	}
}

func TestAttributionTLSNamesAndECH(t *testing.T) {
	a := NewAttributor()
	base := time.Now().UTC()
	a.AddTLSSNI("10.79.0.2", "100.64.66.91", "openapi.music.163.com", false, base)
	a.AddTLSSNI("10.79.0.2", "100.64.66.92", "outer.example-cloud.net", true, base)
	got := a.Attribute("10.79.0.2", "100.64.66.91", base.Add(time.Minute))
	if got.Basis != ProofTLSSNI || !got.Evidence[0].Observed || got.Evidence[0].Inferred {
		t.Fatalf("plain SNI %+v", got.Evidence)
	}
	if got.Caveats == nil || !strings.Contains(got.Caveats[0], "not decrypted") {
		t.Fatalf("missing decryption caveat: %v", got.Caveats)
	}
	got = a.Attribute("10.79.0.2", "100.64.66.92", base.Add(time.Minute))
	if got.Basis != ProofTLSOuter || !got.Evidence[0].Inferred {
		t.Fatalf("ECH outer name must be marked as inference: %+v", got.Evidence)
	}
	if !strings.Contains(got.Caveats[0], "ECH inner name not visible") {
		t.Fatalf("missing ECH caveat: %v", got.Caveats)
	}
	if got := a.Attribute("10.79.0.2", "100.64.66.99", base.Add(time.Minute)); !got.Untitled || got.ServerIP != "100.64.66.99" {
		t.Fatalf("unknown server must stay unknown: %+v", got)
	}
}

func TestAttributionQueryOnlyIsLastResort(t *testing.T) {
	a := NewAttributor()
	base := time.Now().UTC()
	a.AddDNSQuery("10.79.0.2", "lookup-only.example", base)
	got := a.Attribute("10.79.0.2", "100.64.66.95", base.Add(time.Minute))
	if got.Untitled || got.Basis != ProofDNSQuery || !got.Evidence[0].Inferred {
		t.Fatalf("query-only handling %+v", got)
	}
	if !strings.Contains(got.Caveats[0], "no answer observed") {
		t.Fatalf("missing caveat %v", got.Caveats)
	}
	a.AddDNSAnswer("10.79.0.2", "lookup-only.example", "100.64.66.95", 60*time.Second, base)
	if got = a.Attribute("10.79.0.2", "100.64.66.95", base.Add(30*time.Second)); got.Basis != ProofDNSAnswer || len(got.Evidence) != 1 {
		t.Fatalf("answer must outrank the bare query: %+v", got.Evidence)
	}
}

func TestAttributorBoundsMemory(t *testing.T) {
	a := NewAttributor()
	base := time.Now()
	for range 5000 {
		a.AddDNSAnswer("10.79.0.2", "host.example", "100.64.66.70", 60*time.Second, base)
		a.AddTLSSNI("10.79.0.2", "100.64.66.70", "host.example", false, base)
	}
	snap := a.Snapshot()
	if snap["dns_answers"].(int) != 2048 || snap["tls_sni_records"].(int) != 1024 {
		t.Fatalf("bounds not applied: %v", snap)
	}
	if snap["dns_window_cap_seconds"].(int) != 1800 {
		t.Fatalf("window cap %v", snap["dns_window_cap_seconds"])
	}
}

func TestAddHTTPHostStripsPortButKeepsIPv6Literal(t *testing.T) {
	a := NewAttributor()
	base := time.Now()
	a.AddHTTPHost("10.79.0.2", "100.64.66.70", "iot102.music.126.net:8080", base)
	a.AddHTTPHost("fd00::20", "fd00::8", "[fd00::8]:80", base)
	if got := a.Attribute("10.79.0.2", "100.64.66.70", base.Add(time.Second)); got.Basis != ProofHTTPHost || got.Evidence[0].Domain != "iot102.music.126.net" {
		t.Fatalf("port not stripped: %+v", got.Evidence)
	}
	if got := a.Attribute("fd00::20", "fd00::8", base.Add(time.Second)); got.Basis != ProofHTTPHost || got.Evidence[0].Domain != "fd00::8" {
		t.Fatalf("ipv6 literal mangled: %+v", got.Evidence)
	}
}

func TestTrafficLedgerKeepsLayersAndUnknownBucket(t *testing.T) {
	l := NewTrafficLedger()
	a := NewAttributor()
	base := time.Now().UTC()
	a.AddHTTPHost("10.79.0.2", "100.64.66.80", "iot102.music.126.net", base)
	attrib := a.Attribute("10.79.0.2", "100.64.66.80", base.Add(time.Second))
	l.Add(attrib, 1000, 20000, 900, 19000, 18000, 1000, true, "206", true)
	l.Add(attrib, 500, 10000, 450, 9500, 9500, 0, true, "304", true)
	untitled := a.Attribute("10.79.0.2", "100.64.66.99", base.Add(time.Second))
	l.Add(untitled, 200, 5000, 180, 4800, 4800, 0, false, "", false)

	got := l.Domains()
	if len(got) != 2 {
		t.Fatalf("domains %+v", got)
	}
	first := got[0]
	if first.Domain != "iot102.music.126.net" || first.Proof != ProofHTTPHost || !first.Observed {
		t.Fatalf("ranking or proof %+v", first)
	}
	if first.DownloadIPBytes != 30000 || first.DownloadPayload != 28500 || first.UniquePayload != 27500 || first.RetransmitPayload != 1000 {
		t.Fatalf("byte layers merged or lost: %+v", first)
	}
	if first.Requests != 2 || first.CompleteTx != 2 || first.StatusCounts["206"] != 1 || first.StatusCounts["304"] != 1 {
		t.Fatalf("transaction accounting %+v", first)
	}
	last := got[1]
	if last.Domain != UnknownDomain || last.Proof != ProofUnknown || last.DownloadPayload != 4800 {
		t.Fatalf("unknown bucket %+v", last)
	}
	if len(first.ServerIPs) != 1 || first.ServerIPs[0] != "100.64.66.80" {
		t.Fatalf("server ips %+v", first.ServerIPs)
	}
}
