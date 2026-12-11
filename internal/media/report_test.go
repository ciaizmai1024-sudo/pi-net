package media

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func analysisFixture() []TransactionRecord {
	base := time.Now().UTC().Truncate(time.Millisecond)
	domain := "iot102.music.126.net"
	return []TransactionRecord{
		{At: base, Phase: "play_start", Domain: domain, Proof: ProofHTTPHost, TargetHMAC: "aaa111", ETagHMAC: "etag-1",
			Method: "GET", Status: 200, PathClass: "audio", HasRange: false, ContentRange: "bytes 0-99999/100000",
			DeclaredLength: 100000, DeclaredKnown: true, ObservedBytes: 99900, PayloadKnown: true,
			ContentType: "audio/mpeg", CacheControl: "max-age=31536000", Paired: true, FlowID: "flow-1", ServerIP: "100.64.66.80"},
		{At: base.Add(20 * time.Second), Phase: "repeat_start", Domain: domain, Proof: ProofHTTPHost, TargetHMAC: "aaa111",
			ETagHMAC: "etag-1", Method: "GET", Status: 206, PathClass: "audio", HasRange: true, Range: "bytes=0-99999",
			ContentRange: "bytes 0-99999/100000", DeclaredLength: 100000, DeclaredKnown: true, ObservedBytes: 100050,
			PayloadKnown: true, ContentType: "audio/mpeg", CacheControl: "max-age=31536000, must-revalidate",
			Paired: true, FlowID: "flow-1", ServerIP: "100.64.66.80"},
		{At: base.Add(21 * time.Second), Phase: "repeat_start", Domain: domain, Proof: ProofHTTPHost, TargetHMAC: "bbb222",
			Method: "HEAD", Status: 304, PathClass: "audio", DeclaredKnown: false, PayloadKnown: true, ObservedBytes: 240,
			CacheControl: "no-cache", Paired: true, FlowID: "flow-2", ServerIP: "100.64.66.81"},
		{At: base.Add(22 * time.Second), Phase: "repeat_start", Domain: UnknownDomain, Proof: ProofUnknown, Method: "GET",
			Status: 200, Paired: false, FlowID: "flow-3", ServerIP: "100.64.66.99", PayloadKnown: false},
	}
}

func TestHTTPAnalysisPerDomainAggregates(t *testing.T) {
	rows := Analyze(analysisFixture())
	if len(rows) != 2 {
		t.Fatalf("rows %+v", rows)
	}
	music := rows[0]
	if music.Domain != "iot102.music.126.net" || music.Proof != ProofHTTPHost || !music.Observed || music.Inferred {
		t.Fatalf("name evidence %+v", music)
	}
	if music.Transactions != 3 || music.Methods["GET"] != 2 || music.Methods["HEAD"] != 1 {
		t.Fatalf("methods %+v", music)
	}
	if music.Statuses["200"] != 1 || music.Statuses["206"] != 1 || music.Statuses["304"] != 1 {
		t.Fatalf("statuses %+v", music)
	}
	if music.Responses200 != 1 || music.Responses206 != 1 || music.Responses304 != 1 || music.RangeRequests != 1 {
		t.Fatalf("status/range counters %+v", music)
	}
	if music.DeclaredLengthTotal != 200000 || music.DeclaredKnownCount != 2 {
		t.Fatalf("declared length %+v", music)
	}
	if music.ObservedPayloadTotal != 99900+100050+240 || music.PayloadKnownCount != 3 {
		t.Fatalf("observed payload %+v", music)
	}
	if music.CacheDirectives["max-age"] != 2 || music.CacheDirectives["must-revalidate"] != 1 || music.CacheDirectives["no-cache"] != 1 {
		t.Fatalf("cache directives %+v", music.CacheDirectives)
	}
	if music.ContentTypes["audio/mpeg"] != 2 || music.PathClasses["audio"] != 3 {
		t.Fatalf("content type / path class %+v", music)
	}
	if music.Connections != 2 || music.ReusedConnections != 1 || music.TransactionsOnReused != 2 {
		t.Fatalf("connection reuse %+v", music)
	}
	if music.Phases["play_start"] != 1 || music.Phases["repeat_start"] != 2 {
		t.Fatalf("phase split %+v", music.Phases)
	}
	if music.ETagDistinct != 1 || music.ETagReuseTx != 2 {
		t.Fatalf("etag accounting %+v", music)
	}
	if len(music.Caveats) == 0 || !strings.Contains(music.Caveats[0], "Host") {
		t.Fatalf("name provenance caveat missing: %v", music.Caveats)
	}
	unknown := rows[1]
	if unknown.Domain != UnknownDomain || unknown.Proof != ProofUnknown || unknown.Transactions != 1 {
		t.Fatalf("unknown row %+v", unknown)
	}
}

func TestHTTPAnalysisRepeatCandidatesAreLabelledAsCandidates(t *testing.T) {
	rows := Analyze(analysisFixture())
	kinds := map[string]RepeatCandidate{}
	for _, c := range rows[0].RepeatCandidates {
		kinds[c.Kind] = c
	}
	for _, want := range []string{CandidateETagReuse, CandidateTargetRepeat, CandidateRangeOverlap} {
		c, ok := kinds[want]
		if !ok {
			t.Fatalf("missing candidate %s in %+v", want, rows[0].RepeatCandidates)
		}
		if c.NotProven == "" {
			t.Fatalf("candidate %s must state what it does not prove", want)
		}
		if len(c.Phases) == 0 {
			t.Fatalf("candidate %s must say which phases it spans", want)
		}
	}
	if kinds[CandidateETagReuse].Domain != "iot102.music.126.net" {
		t.Fatalf("candidate not attached to the name: %+v", kinds[CandidateETagReuse])
	}
	if kinds[CandidateRangeOverlap].Detail == "" {
		t.Fatalf("range overlap candidate lacks detail")
	}
}

func TestParseContentRangeRejectsGarbage(t *testing.T) {
	for _, ok := range []string{"bytes 0-99/100", "bytes 100-199/*", "bytes\t7-8/9", "  bytes 5-6/7  ", "BYTES 5-6/7"} {
		if _, good := parseContentRange(ok); !good {
			t.Fatalf("%q rejected", ok)
		}
	}
	for _, bad := range []string{"", "bytes abc-def/10", "bytes 100-", "0-100", "bytes /100", "bytes 9-0/10"} {
		if got, good := parseContentRange(bad); good {
			t.Fatalf("%q accepted as %v", bad, got)
		}
	}
}

func TestTransactionRingIsBoundedAndSaysSo(t *testing.T) {
	r := NewTransactionRing(64)
	for range 200 {
		r.Add(TransactionRecord{Domain: "x.example", FlowID: "f"})
	}
	if r.Len() != 64 {
		t.Fatalf("len %d", r.Len())
	}
	if r.Dropped() != 136 {
		t.Fatalf("dropped %d", r.Dropped())
	}
	got := r.Records()
	got[0].Domain = "mutated"
	if r.Records()[0].Domain != "x.example" {
		t.Fatal("Records must return a copy")
	}
}

func TestSilentPhaseCandidatesDescribeWhatTheyCannotProve(t *testing.T) {
	base := time.Now()
	ranges := []PhaseRange{{Phase: "idle", Start: base, End: base.Add(10 * time.Second)},
		{Phase: "repeat_stable", Start: base.Add(10 * time.Second), End: base.Add(40 * time.Second)},
		{Phase: "repeat_stop", Start: base.Add(40 * time.Second), End: base.Add(50 * time.Second)}}
	rows := []PhaseTotals{{Phase: "idle"}, {Phase: "repeat_stable", Packets: 12, DownloadIPBytes: 16000, DownloadPayload: 8000, Requests: 0},
		{Phase: "repeat_stop", Packets: 3, Requests: 2}}
	got := SilentPhaseCandidates(ranges, rows)
	if len(got) != 1 {
		t.Fatalf("candidates %+v", got)
	}
	c := got[0]
	if c.Kind != CandidateSilentPhase || c.Phases[0] != "repeat_stable" {
		t.Fatalf("candidate %+v", c)
	}
	if !strings.Contains(c.Detail, "没有新的 HTTP 事务") || c.NotProven == "" {
		t.Fatalf("candidate must explain itself and its limits: %+v", c)
	}
	if !c.FirstAt.Equal(base.Add(10 * time.Second)) {
		t.Fatalf("candidate must carry the phase window: %+v", c)
	}
}

func TestWriteReportWritesFilesAndChecksums(t *testing.T) {
	dir := t.TempDir()
	report := Report{GeneratedAt: time.Date(2026, 12, 11, 18, 0, 0, 0, time.UTC), Experiment: ExperimentMeta{
		StartedAt: time.Now(), EndedAt: time.Now().Add(5 * time.Minute), Interface: "wlan0", ClientIP: "10.79.0.2",
		ClientMAC: "4c:fc:aa:8e:fc:5e", Ports: "80", DatabasePath: "/var/lib/pinet-media/experiment.db",
		APIAddress: "127.0.0.1:18092", Samples: 3}, Limits: DefaultLimits(),
		Domains: Analyze(analysisFixture()), PhaseRanges: []PhaseRange{{Phase: "idle", Start: time.Now(), Duration: 10}},
		Phases: []PhaseTotals{{Phase: "idle", Packets: 1, DownloadIPBytes: 100}}, Notes: StandardNotes(),
		Candidates: MergeCandidates(Analyze(analysisFixture()), SilentPhaseCandidates([]PhaseRange{{Phase: "repeat_stable"}},
			[]PhaseTotals{{Phase: "repeat_stable", Packets: 4, DownloadIPBytes: 1000}}))}
	yes := true
	report.Integrity = &yes
	path, files, err := WriteReport(dir, report, []Sample{{At: time.Now(), IntervalMS: 1000, ProcessRSSBytes: 1 << 20}})
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 5 {
		t.Fatalf("files %v", files)
	}
	sums, err := os.ReadFile(filepath.Join(path, "CHECKSUMS.txt"))
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(strings.TrimSpace(string(sums)), "\n") {
		parts := strings.Fields(line)
		if len(parts) != 2 {
			t.Fatalf("checksum line %q", line)
		}
		raw, err := os.ReadFile(filepath.Join(path, parts[1]))
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(raw)
		if hex.EncodeToString(sum[:]) != parts[0] {
			t.Fatalf("checksum mismatch for %s", parts[1])
		}
	}
	md, err := os.ReadFile(filepath.Join(path, "report.md"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(md)
	for _, want := range []string{"五层分别统计", "阶段时间线", "重复播放候选", "方法边界", "iot102.music.126.net", "http_host_header",
		"content_range_overlap", "不是结论", "没有 MITM", "AF_PACKET 套接字"} {
		if !strings.Contains(text, want) {
			t.Fatalf("report.md missing %q\n%s", want, text)
		}
	}
	raw, err := os.ReadFile(filepath.Join(path, "report.json"))
	if err != nil {
		t.Fatal(err)
	}
	var back Report
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatalf("report.json is not readable: %v", err)
	}
	if back.Experiment.ClientMAC != "4c:fc:aa:8e:fc:5e" || len(back.Domains) != 2 || back.Integrity == nil || !*back.Integrity {
		t.Fatalf("report.json round trip %+v", back)
	}
	if len(back.Notes) != len(StandardNotes()) || len(back.Candidates) == 0 {
		t.Fatalf("report.json lost notes or candidates: %d %d", len(back.Notes), len(back.Candidates))
	}
	if _, err := os.Stat(filepath.Join(path, "samples.jsonl")); err != nil {
		t.Fatal(err)
	}
	// A second run must not overwrite the first.
	path2, _, err := WriteReport(dir, report, nil)
	if err != nil {
		t.Fatal(err)
	}
	if path2 == path {
		t.Fatal("report directory reused, previous run would be overwritten")
	}
}
