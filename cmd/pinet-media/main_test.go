package main

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"pinet/adapters/linux"
	"pinet/internal/media"
	"pinet/internal/telemetry"
)

func TestAPISetAddressMustBeLoopback(t *testing.T) {
	for _, ok := range []string{"127.0.0.1:18092", "[::1]:18092", "localhost:18092", "127.0.0.1:1"} {
		if _, err := validateAPISetAddress(ok); err != nil {
			t.Fatalf("%q rejected: %v", ok, err)
		}
	}
	for _, bad := range []string{"0.0.0.0:18092", ":18092", "*:18092", "100.64.66.1:18092", "172.22.22.5:80", "[::]:80", "garbage"} {
		if _, err := validateAPISetAddress(bad); err == nil {
			t.Fatalf("%q accepted", bad)
		}
	}
}

func newTestExperiment(t *testing.T) *experiment {
	t.Helper()
	capture := &linux.HTTPCapture{Interface: "veth0", MaxFlows: 8, WindowBytes: 4096, HistoryBytes: 512,
		MaxBufferBytes: 1 << 20, IdleTimeout: 30 * time.Second}
	capture.Receive.Store(10)
	capture.Incomplete.Store(1)
	monitor, err := media.NewMonitor(time.Second, 120, func() media.CollectorCounters {
		return collectorCounters(capture, &telemetry.HTTPWriter{}, 512)
	})
	if err != nil {
		t.Fatal(err)
	}
	attributor := media.NewAttributor()
	correlator, err := media.NewCorrelator("", "")
	if err != nil {
		t.Fatal(err)
	}
	phases := media.NewPhaseLog()
	// The experiment process opens its baseline when it starts, so a test marks
	// phases that begin well after that point.
	phases.AutoBaseline(time.Now().Add(-time.Minute))
	accounting := media.NewPhaseAccounting(phases)
	e := &experiment{o: options{clientIP: "10.79.0.2", clientMAC: "02:00:00:00:00:aa", ports: "18199",
		iface: "veth0", apiAddr: "127.0.0.1:18092", queueCapacity: 512, monitorInterval: time.Second,
		markSnapWindow: 5 * time.Second, limits: media.DefaultLimits()},
		capture: capture, writer: &telemetry.HTTPWriter{}, monitor: monitor,
		logger: slog.New(slog.NewTextHandler(io.Discard, nil)), start: time.Now(),
		phases:       phases,
		accounting:   accounting,
		transactions: media.NewTransactionRing(256),
		attributor:   attributor, ledger: media.NewTrafficLedger(), correlator: correlator}
	return e
}

func TestFinishRecordsReasonsAndBreaksIntegrity(t *testing.T) {
	e := newTestExperiment(t)
	e.monitor.Sample(time.Now(), time.Now().UTC(), media.CollectorStats{SocketDroppedKnown: true, InterfaceKnown: true})
	e.finish("afpacket_socket_dropped +3")
	if !e.stoppedNow() || e.isRunning() {
		t.Fatalf("state after finish: stopped=%v running=%v", e.stoppedNow(), e.isRunning())
	}
	if got := e.reasons(); len(got) != 1 || got[0] != "afpacket_socket_dropped +3" {
		t.Fatalf("reasons %v", got)
	}
	e.mu.Lock()
	ok, problems, summary := e.integrityOK, e.integrityProblems, e.summary
	e.mu.Unlock()
	if ok {
		t.Fatalf("integrity must be false, problems %v", problems)
	}
	if summary["capture_integrity"] != false {
		t.Fatalf("summary %v", summary)
	}
	// A second finish must not add reasons or reset the first decision.
	e.finish("signal_received")
	if got := e.reasons(); len(got) != 1 {
		t.Fatalf("reasons after second finish %v", got)
	}
}

func TestExperimentReportsRunningOnlyWhileActive(t *testing.T) {
	e := newTestExperiment(t)
	if e.isRunning() {
		t.Fatal("an experiment that never started must not report running")
	}
	e.setRunning(true)
	if !e.isRunning() {
		t.Fatal("a live experiment must report running")
	}
	rr := httptest.NewRecorder()
	e.handleState(rr, httptest.NewRequest(http.MethodGet, "/api/media/state", nil))
	var state map[string]any
	if err := json.NewDecoder(rr.Body).Decode(&state); err != nil {
		t.Fatal(err)
	}
	if state["running"] != true || state["stopped"] != false {
		t.Fatalf("live state %+v", state)
	}
	e.finish("signal_received")
	if e.isRunning() {
		t.Fatal("finished experiment still reports running")
	}
	rr = httptest.NewRecorder()
	e.handleState(rr, httptest.NewRequest(http.MethodGet, "/api/media/state", nil))
	if err := json.NewDecoder(rr.Body).Decode(&state); err != nil {
		t.Fatal(err)
	}
	if state["running"] != false || state["stopped"] != true {
		t.Fatalf("finished state %+v", state)
	}
}

func TestPhaseMarkSnapsToARealPacketArrival(t *testing.T) {
	e := newTestExperiment(t)
	// The most recent observation is the boundary a mark should snap to, instead
	// of the instant the request was handled.
	// The observation is 2s old: inside the snap window and after the baseline.
	packet := time.Now().Add(-2 * time.Second).UTC().Truncate(time.Millisecond)
	e.accounting.AddPacket(packet, false, 1400)
	rr := httptest.NewRecorder()
	e.handleMark(rr, httptest.NewRequest(http.MethodPost, "/api/media/mark?phase=play_start", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("code %d body %s", rr.Code, rr.Body.String())
	}
	var out map[string]any
	if err := json.NewDecoder(rr.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	if out["accepted"] != true {
		t.Fatalf("mark refused: %v", out)
	}
	boundary, err := time.Parse(time.RFC3339Nano, out["boundary_at"].(string))
	if err != nil {
		t.Fatal(err)
	}
	if !boundary.Equal(packet) {
		t.Fatalf("boundary %v is not the packet arrival %v", boundary, packet)
	}
	// This mock capture publishes no kernel timestamps, so kernel precision must
	// not be claimed even though the boundary is a real observation time.
	if out["kernel_clock"] != false {
		t.Fatalf("kernel clock claimed without kernel timestamps: %v", out)
	}
	if out["mark_at"].(string) == "" {
		t.Fatal("mark time must be recorded separately from the boundary")
	}
	if n := len(out["ranges"].([]any)); n != 2 {
		t.Fatalf("ranges %v", out["ranges"])
	}
	rr = httptest.NewRecorder()
	e.handleMark(rr, httptest.NewRequest(http.MethodPost, "/api/media/mark?phase=play_start", nil))
	if rr.Code != http.StatusConflict {
		t.Fatalf("repeat mark code %d", rr.Code)
	}
	rr = httptest.NewRecorder()
	e.handleMark(rr, httptest.NewRequest(http.MethodPost, "/api/media/mark?phase=guessing", nil))
	if rr.Code != http.StatusConflict {
		t.Fatalf("unknown phase code %d", rr.Code)
	}
	rr = httptest.NewRecorder()
	e.handleMark(rr, httptest.NewRequest(http.MethodPost, "/api/media/mark?phase=play_stable&packet_at="+
		packet.Add(time.Second).UTC().Format(time.RFC3339Nano), nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("explicit packet_at refused: %s", rr.Body.String())
	}
	out = map[string]any{}
	if err := json.NewDecoder(rr.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	if out["kernel_clock"] != true {
		t.Fatalf("explicit packet time must be kernel clock: %v", out)
	}
	rr = httptest.NewRecorder()
	e.handlePhases(rr, httptest.NewRequest(http.MethodGet, "/api/media/phases", nil))
	var phases map[string]any
	if err := json.NewDecoder(rr.Body).Decode(&phases); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"ranges", "phases", "domains", "timeline", "byte_layer_notes", "timestamp_source", "uncertain_boundaries"} {
		if _, ok := phases[key]; !ok {
			t.Fatalf("phases response missing %s", key)
		}
	}
	rows := phases["phases"].([]any)
	if len(rows) != 3 {
		t.Fatalf("phase rows %+v", rows)
	}
	first := rows[0].(map[string]any)
	if first["phase"] != "idle" || first["observed_packets"].(float64) != 1 || first["download_ip_bytes"].(float64) != 1400 {
		t.Fatalf("idle phase accounting %+v", first)
	}
	if first["upload_ip_bytes"].(float64) != 0 {
		t.Fatalf("direction mixing %+v", first)
	}
	rr = httptest.NewRecorder()
	e.handleMark(rr, httptest.NewRequest(http.MethodGet, "/api/media/mark?phase=play_stop", nil))
	if rr.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET mark code %d", rr.Code)
	}
	e.finish("max_duration_timer")
	rr = httptest.NewRecorder()
	e.handleState(rr, httptest.NewRequest(http.MethodGet, "/api/media/state", nil))
	var state map[string]any
	if err := json.NewDecoder(rr.Body).Decode(&state); err != nil {
		t.Fatal(err)
	}
	if state["phase_ranges"] == nil || state["phase_timeline"] == nil {
		t.Fatalf("state must carry the timeline: %v", state)
	}
	summary := state["summary"].(map[string]any)
	if summary["phase_ranges"] == nil || summary["phase_totals"] == nil {
		t.Fatalf("finish must record the phase table: %v", summary)
	}
	timeline := state["phase_timeline"].(map[string]any)
	if timeline["finished"] != true {
		t.Fatalf("timeline not closed after finish: %v", timeline)
	}
	ranges := state["phase_ranges"].([]any)
	last := ranges[len(ranges)-1].(map[string]any)
	if last["closed_by"] == nil {
		t.Fatalf("closing mark missing: %v", last)
	}
}

func ptrInt(v int) *int { return &v }

func TestBuildReportAndWriteReportFiles(t *testing.T) {
	e := newTestExperiment(t)
	// The timeline sits in the past: boundaries arrive before the report is
	// assembled, which is how a real run looks.
	base := time.Now().Add(-60 * time.Second).UTC().Truncate(time.Millisecond)
	markAt := base.Add(55 * time.Second)
	for _, spec := range []struct {
		phase   string
		at      time.Duration
		packets int
	}{{"play_start", 10 * time.Second, 0}, {"play_stable", 30 * time.Second, 0}, {"play_stop", 40 * time.Second, 0},
		{"repeat_start", 45 * time.Second, 0}, {"repeat_stable", 50 * time.Second, 0}} {
		if err := e.phases.Mark(spec.phase, base.Add(spec.at), markAt, true, media.SourceManual); err != nil {
			t.Fatalf("mark %s: %v", spec.phase, err)
		}
	}
	e.accounting.AddPacket(base.Add(time.Second), false, 1400)
	e.accounting.AddPayload(base.Add(time.Second), false, 1340)
	e.accounting.AddPacket(base.Add(12*time.Second), false, 1400)
	e.accounting.AddPayload(base.Add(12*time.Second), false, 1340)
	// A phase with traffic but no new HTTP transaction is the observable shape of
	// a continued stream or a client-side cache hit.
	e.accounting.AddPacket(base.Add(52*time.Second), false, 1400)
	e.accounting.AddPayload(base.Add(52*time.Second), false, 1340)
	var body int64 = 100000
	payload := uint64(99900)
	ev := telemetry.HTTPAuditEvent{Timestamp: base.Add(12 * time.Second), ClientIP: "10.79.0.2", DestinationIP: "100.64.66.80",
		Method: "GET", Host: "iot102.music.126.net", TargetHMAC: "target1", ETagHMAC: "etag1", PathClass: "audio",
		ContentRange: "bytes 0-99999/100000", DeclaredContentLength: &body, BytesObserved: &payload,
		Completion: "complete", RequestResponseStatus: "paired", ContentType: "audio/mpeg", CacheControl: "max-age=31536000",
		FlowID: "flow-a"}
	e.attributor.AddHTTPHost(ev.ClientIP, ev.DestinationIP, ev.Host, ev.Timestamp)
	attribution := recordTransaction(e.attributor, e.ledger, e.accounting, ev)
	e.transactions.Add(transactionRecord(e.phases, attribution, ev))
	second := ev
	second.Timestamp = base.Add(32 * time.Second)
	second.Status = ptrInt(206)
	second.Range = "bytes=0-99999"
	attribution = recordTransaction(e.attributor, e.ledger, e.accounting, second)
	e.transactions.Add(transactionRecord(e.phases, attribution, second))

	rep := e.buildReport()
	if rep.Experiment.Interface != "veth0" || rep.Experiment.ClientMAC == "" || rep.Experiment.APIAddress == "" {
		t.Fatalf("experiment meta %+v", rep.Experiment)
	}
	if len(rep.PhaseRanges) != 6 || rep.PhaseRanges[1].Phase != "play_start" || rep.PhaseRanges[5].Phase != "repeat_stable" {
		t.Fatalf("ranges %+v", rep.PhaseRanges)
	}
	if rep.Integrity != nil {
		t.Fatalf("integrity must stay unevaluated before finish: %v", rep.Integrity)
	}
	if rep.Transactions.Held != 2 || rep.Transactions.Paired != 2 {
		t.Fatalf("transaction accounting %+v", rep.Transactions)
	}
	if len(rep.Domains) != 1 || rep.Domains[0].Domain != "iot102.music.126.net" || rep.Domains[0].Proof != media.ProofHTTPHost {
		t.Fatalf("http analysis %+v", rep.Domains)
	}
	if rep.Domains[0].Responses206 != 1 || rep.Domains[0].RangeRequests != 1 || rep.Domains[0].ETagDistinct != 1 {
		t.Fatalf("analysis counters %+v", rep.Domains[0])
	}
	if len(rep.Domains[0].RepeatCandidates) == 0 || len(rep.Candidates) == 0 {
		t.Fatalf("repeat candidates missing: %+v", rep.Candidates)
	}
	silent := false
	for _, c := range rep.Candidates {
		if c.Kind == media.CandidateSilentPhase {
			if len(c.Phases) != 1 {
				t.Fatalf("silent candidate must name exactly one phase: %+v", c)
			}
			if c.Phases[0] == "repeat_stable" {
				silent = true
			}
		}
	}
	if !silent {
		t.Fatalf("repeat_stable had bytes but no request, so a silent-phase candidate is expected: %+v", rep.Candidates)
	}
	if rep.Phases[5].Phase != "repeat_stable" || rep.Phases[5].Requests != 0 || rep.Phases[5].Packets == 0 {
		t.Fatalf("phase table %+v", rep.Phases)
	}
	if rep.Domains[0].Phases["play_start"] != 1 || rep.Domains[0].Phases["play_stable"] != 1 {
		t.Fatalf("per-name phase split %+v", rep.Domains[0].Phases)
	}
	if len(rep.Notes) != len(media.StandardNotes()) {
		t.Fatalf("notes %+v", rep.Notes)
	}
	if rep.Loss.AFPacketKnown {
		t.Fatal("this mock capture publishes no socket drop counter")
	}
	if len(rep.Phases) < 6 || rep.Phases[0].Packets == 0 || rep.Phases[1].DownloadPayload == 0 {
		t.Fatalf("phase totals %+v", rep.Phases)
	}

	e.o.reportDir = t.TempDir()
	rr := httptest.NewRecorder()
	e.handleReport(rr, httptest.NewRequest(http.MethodPost, "/api/media/report", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("report write %d %s", rr.Code, rr.Body.String())
	}
	var written struct {
		Directory string   `json:"directory"`
		Files     []string `json:"files"`
	}
	if err := json.NewDecoder(rr.Body).Decode(&written); err != nil {
		t.Fatal(err)
	}
	if written.Directory == "" || len(written.Files) != 5 {
		t.Fatalf("written files %+v", written)
	}
	md, err := os.ReadFile(written.Directory + "/report.md")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(md), "iot102.music.126.net") || !strings.Contains(string(md), "阶段时间线") {
		t.Fatalf("report.md incomplete:\n%s", md)
	}
	rr = httptest.NewRecorder()
	e.handleReport(rr, httptest.NewRequest(http.MethodGet, "/api/media/report", nil))
	var got map[string]any
	if err := json.NewDecoder(rr.Body).Decode(&got); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"loss_layers", "phase_ranges", "phase_totals", "http_analysis", "repeat_play_candidates", "resource", "notes"} {
		if _, ok := got[key]; !ok {
			t.Fatalf("report json missing %s", key)
		}
	}
	e.o.reportDir = ""
	rr = httptest.NewRecorder()
	e.handleReport(rr, httptest.NewRequest(http.MethodPost, "/api/media/report", nil))
	if rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("disabled report directory code %d", rr.Code)
	}
}

func TestMonitorAPIExposesLatestRecentAndPeaks(t *testing.T) {
	e := newTestExperiment(t)
	now := time.Now()
	e.monitor.Sample(now, now.UTC(), media.CollectorStats{ProcessRSSBytes: 20 << 20, ProcessRSSPeakBytes: 21 << 20,
		MachineCPUJiffies: 1000, MachineIdleJiffies: 900, TemperatureMilliC: 48_000, TemperatureKnown: true,
		SocketDroppedKnown: true, InterfaceKnown: true, MemAvailableBytes: 400 << 20})
	e.monitor.Sample(now.Add(time.Second), now.Add(time.Second).UTC(), media.CollectorStats{ProcessRSSBytes: 30 << 20, ProcessRSSPeakBytes: 31 << 20,
		MachineCPUJiffies: 2000, MachineIdleJiffies: 1700, TemperatureMilliC: 51_000, TemperatureKnown: true,
		SocketDroppedKnown: true, InterfaceKnown: true, QueueDepth: 12, QueueCapacity: 512, MemAvailableBytes: 380 << 20})

	rr := httptest.NewRecorder()
	e.handleMonitor(rr, httptest.NewRequest(http.MethodGet, "/api/media/monitor", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("code %d", rr.Code)
	}
	var body map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body["running"] != false || body["samples_kept"] != float64(2) {
		t.Fatalf("body %v", body)
	}
	if body["latest"] == nil {
		t.Fatal("latest missing")
	}
	latest := body["latest"].(map[string]any)
	if latest["process_rss_bytes"] != float64(30<<20) || latest["temperature_mc"] != float64(51_000) {
		t.Fatalf("latest %v", latest)
	}
	if len(body["recent"].([]any)) != 2 {
		t.Fatalf("recent %v", body["recent"])
	}
	peaks := body["peaks"].(map[string]any)
	if peaks["process_rss_peak_bytes"] != float64(31<<20) || peaks["temperature_mc"] != float64(51_000) {
		t.Fatalf("peaks %v", peaks)
	}
	if _, ok := body["limits"].(map[string]any); !ok {
		t.Fatal("limits must be reported so the panel can show the ceilings")
	}

	rr = httptest.NewRecorder()
	e.handleState(rr, httptest.NewRequest(http.MethodGet, "/api/media/state", nil))
	var state map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &state); err != nil {
		t.Fatal(err)
	}
	counters := state["counters"].(map[string]any)
	if counters["received_packets"] != float64(10) || counters["incomplete_events"] != float64(1) {
		t.Fatalf("counters %v", counters)
	}
	if state["interface"] != "veth0" || state["client_mac"] != "02:00:00:00:00:aa" {
		t.Fatalf("state %v", state)
	}
	if state["capture_integrity"] != nil {
		t.Fatalf("capture_integrity must be null before shutdown, got %v", state["capture_integrity"])
	}

	rr = httptest.NewRecorder()
	e.handleMonitor(rr, httptest.NewRequest(http.MethodPost, "/api/media/monitor", nil))
	if rr.Code != http.StatusMethodNotAllowed {
		t.Fatalf("write method accepted: %d", rr.Code)
	}
}
