package main

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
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
	phases.AutoBaseline(time.Now())
	accounting := media.NewPhaseAccounting(phases)
	e := &experiment{o: options{clientIP: "10.79.0.2", clientMAC: "02:00:00:00:00:aa", ports: "18199",
		iface: "veth0", queueCapacity: 512, monitorInterval: time.Second, limits: media.DefaultLimits()},
		capture: capture, writer: &telemetry.HTTPWriter{}, monitor: monitor,
		logger: slog.New(slog.NewTextHandler(io.Discard, nil)), start: time.Now(),
		phases:     phases,
		accounting: accounting,
		attributor: attributor, ledger: media.NewTrafficLedger(), correlator: correlator}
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
