// Command pinet-media runs an isolated media traffic experiment: the passive
// HTTP/1 capture chain plus a one-second resource monitor, protective
// automatic stop, and (in later stages) phase marks, domain attribution and a
// generated report. It is a separate process with its own SQLite file and its
// own loopback API; running it never touches the production collectors.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"pinet/adapters/linux"
	"pinet/adapters/sqlite"
	"pinet/internal/config"
	"pinet/internal/media"
	"pinet/internal/telemetry"
	"pinet/internal/web"
)

type options struct {
	database  string
	apiAddr   string
	iface     string
	clientIP  string
	clientIPv string
	clientMAC string
	ports     string
	keyFile   string

	dnsAPI              string
	tlsAPI              string
	correlationInterval time.Duration
	markSnapWindow      time.Duration
	reportDir           string
	reportTransactions  int

	maxFlows      int
	windowBytes   int
	historyBytes  int
	maxBuffer     int
	socketBuffer  int
	queueCapacity int
	batchSize     int
	idleSeconds   int
	retentionDays int

	monitorInterval time.Duration
	monitorSamples  int

	limits media.Limits
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "mark" {
		fmt.Fprintln(os.Stderr, "mark requires the phase engine (added with the phase stage)")
		os.Exit(2)
	}
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "pinet-media:", err)
		os.Exit(1)
	}
}

func registerFlags(fs *flag.FlagSet, o *options) {
	o.limits = media.DefaultLimits()
	fs.StringVar(&o.database, "db", "", "SQLite file for this experiment (required)")
	fs.StringVar(&o.apiAddr, "api", "127.0.0.1:18092", "loopback API address; 0.0.0.0 and LAN binds are rejected")
	fs.StringVar(&o.iface, "interface", "", "interface to observe (required)")
	fs.StringVar(&o.clientIP, "client-ip", "", "client IPv4 to normalise flows to (required)")
	fs.StringVar(&o.clientIPv, "client-ipv6", "", "client IPv6 to normalise flows to")
	fs.StringVar(&o.clientMAC, "client-mac", "", "client Ethernet MAC (required)")
	fs.StringVar(&o.ports, "ports", "80", "comma separated TCP server ports")
	fs.StringVar(&o.keyFile, "key-file", "", "0600 HMAC key file (required)")
	fs.StringVar(&o.dnsAPI, "dns-api", "http://127.0.0.1:18080", "read-only gateway DNS inventory API, loopback only (empty disables DNS evidence)")
	fs.StringVar(&o.tlsAPI, "tls-api", "http://127.0.0.1:18081", "read-only TLS audit API for ClientHello names, loopback only (empty disables TLS evidence)")
	fs.DurationVar(&o.correlationInterval, "correlation-interval", 5*time.Second, "how often DNS and TLS evidence is refreshed")
	fs.DurationVar(&o.markSnapWindow, "mark-snap-window", 5*time.Second, "how far back a manual phase mark may snap to a real packet arrival")
	fs.StringVar(&o.reportDir, "report-dir", "", "write the experiment report into this directory when the run ends (empty disables file output)")
	fs.IntVar(&o.reportTransactions, "report-transactions", 20000, "transactions kept in memory for the HTTP analysis")
	fs.IntVar(&o.maxFlows, "max-flows", 64, "maximum simultaneously tracked TCP flows")
	fs.IntVar(&o.windowBytes, "window-bytes", 16384, "per-direction TCP reassembly window")
	fs.IntVar(&o.historyBytes, "history-bytes", 4096, "per-direction consumed-byte history ring")
	fs.IntVar(&o.maxBuffer, "max-buffer-bytes", 0, "total reassembly buffer budget (0 derives it from flows x window)")
	fs.IntVar(&o.socketBuffer, "socket-buffer-bytes", 8<<20, "AF_PACKET socket buffer")
	fs.IntVar(&o.queueCapacity, "queue-capacity", 512, "bounded persistence queue")
	fs.IntVar(&o.batchSize, "batch-size", 128, "persistence batch size")
	fs.IntVar(&o.idleSeconds, "idle-seconds", 60, "flow idle timeout")
	fs.IntVar(&o.retentionDays, "retention-days", 7, "event retention")
	fs.DurationVar(&o.monitorInterval, "monitor-interval", time.Second, "resource sample interval")
	fs.IntVar(&o.monitorSamples, "monitor-samples", 1860, "samples kept in memory")
	fs.DurationVar(&o.limits.MaxDuration, "max-duration", o.limits.MaxDuration, "hard experiment ceiling")
	fs.Uint64Var(&o.limits.RSSLimitBytes, "rss-limit-bytes", o.limits.RSSLimitBytes, "collector RSS ceiling")
	fs.Int64Var(&o.limits.TempLimitMilliC, "temp-limit-mc", o.limits.TempLimitMilliC, "CPU temperature ceiling in millidegrees")
	fs.IntVar(&o.limits.QueueHighPercent, "queue-high-percent", o.limits.QueueHighPercent, "queue watermark percent")
	fs.IntVar(&o.limits.QueueHighConsec, "queue-high-samples", o.limits.QueueHighConsec, "consecutive samples at the watermark")
	var cpuPct, holdSecs float64
	fs.Float64Var(&cpuPct, "cpu-limit-percent", o.limits.ProcessCPUPercent, "collector CPU ceiling as a share of one core")
	fs.Float64Var(&holdSecs, "cpu-hold-seconds", o.limits.ProcessCPUHold.Seconds(), "how long that CPU may persist")
	fs.Uint64Var(&o.limits.MinAvailableBytes, "min-available-bytes", o.limits.MinAvailableBytes, "minimum free memory")
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: pinet-media [flags]")
		fs.PrintDefaults()
	}
	if err := fs.Parse(os.Args[1:]); err != nil {
		panic(err)
	}
	o.limits.ProcessCPUPercent = cpuPct
	o.limits.ProcessCPUHold = time.Duration(holdSecs * float64(time.Second))
}

// validateAPISetAddress keeps the management surface on loopback: the API must
// never be reachable from the LAN or the WAN side.
func validateAPISetAddress(addr string) (string, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "", fmt.Errorf("API address: %w", err)
	}
	if host == "" || host == "0.0.0.0" || host == "::" || host == "*" {
		return "", fmt.Errorf("API address %q must be loopback; wildcard binds are refused", addr)
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		ips, e := net.LookupIP(host)
		if e != nil || len(ips) == 0 {
			return "", fmt.Errorf("API address %q does not resolve", addr)
		}
		ip, _ = netip.ParseAddr(ips[0].String())
	}
	if !ip.IsLoopback() {
		return "", fmt.Errorf("API address %q is not loopback", addr)
	}
	return net.JoinHostPort(host, port), nil
}

type experiment struct {
	attributor   *media.Attributor
	ledger       *media.TrafficLedger
	correlator   *media.Correlator
	phases       *media.PhaseLog
	accounting   *media.PhaseAccounting
	transactions *media.TransactionRing
	o            options
	store        *sqlite.Store
	capture      *linux.HTTPCapture
	writer       *telemetry.HTTPWriter
	monitor      *media.Monitor
	guard        *media.Guard
	logger       *slog.Logger

	mu                sync.Mutex
	start             time.Time
	running           bool
	stopped           bool
	stopReasons       []string
	ended             time.Time
	summary           map[string]any
	integrityOK       bool
	integrityKnown    bool
	integrityProblems []string
}

func (e *experiment) collectorCounters() media.CollectorCounters {
	c := e.capture
	w := e.writer
	out := media.CollectorCounters{ActiveFlows: c.ActiveFlows.Load(), FramesTruncated: c.Truncated.Load(),
		TimestampsMissing: c.TimestampsMissing.Load(), IncompleteEvents: c.Incomplete.Load(),
		ReassemblyDiscarded: c.TCPDiscardedBytes.Load(), ReassemblyOverflows: c.TCPWindowOverflows.Load(),
		QueueCapacity: uint64(e.o.queueCapacity)}
	if c.DropAvailable.Load() {
		out.SocketDropped, out.SocketDroppedKnown = c.KernelDropped.Load(), true
	}
	if packets, dropped, missed, errs, ok := c.InterfaceStatisticsSinceStart(); ok {
		_ = packets
		out.InterfaceDropped, out.InterfaceMissed, out.InterfaceErrors, out.InterfaceKnown = dropped, missed, errs, true
	}
	if w != nil {
		out.QueueDepth, out.QueueMaxDepth, out.QueueDropped = uint64(w.QueueLength()), uint64(w.QueueMax()), w.Dropped.Load()
		out.SQLiteWriteErrors = w.WriteErrs.Load()
	}
	return out
}

// recordTransaction feeds the per-name ledger from one HTTP transaction. Only
// the byte layers this layer actually measures are filled: response payload is
// observed TCP payload, and IP-layer totals come from phase accounting instead.
func recordTransaction(a *media.Attributor, l *media.TrafficLedger, acc *media.PhaseAccounting, ev telemetry.HTTPAuditEvent) media.Attribution {
	attribution := a.Attribute(ev.ClientIP, ev.DestinationIP, ev.Timestamp)
	status := ""
	if ev.Status != nil {
		status = fmt.Sprint(*ev.Status)
	}
	var payload uint64
	if ev.BytesObserved != nil {
		payload = *ev.BytesObserved
	}
	complete := ev.Completion == "complete"
	l.Add(attribution, 0, 0, 0, payload, 0, 0, true, status, complete)
	// The transaction is placed in a phase by the kernel receive time of its
	// packets, which is the clock carried on the event.
	acc.AddTransaction(ev.Timestamp, attribution, status, complete, payload)
	return attribution
}

// transactionRecord keeps the report-relevant fields of one transaction: no URL,
// no header text beyond cache-relevant values, no payload.
func transactionRecord(phases *media.PhaseLog, attribution media.Attribution, ev telemetry.HTTPAuditEvent) media.TransactionRecord {
	domain, proof, _, _, _ := media.BoundIdentity(attribution)
	rec := media.TransactionRecord{At: ev.Timestamp, Phase: phases.PhaseOf(ev.Timestamp), Domain: domain, Proof: proof,
		SharedIP: attribution.SharedIP, TargetHMAC: ev.TargetHMAC, ETagHMAC: ev.ETagHMAC, Method: ev.Method,
		PathClass: ev.PathClass, HasRange: ev.Range != "", Range: ev.Range, ContentRange: ev.ContentRange,
		ContentType: ev.ContentType, CacheControl: ev.CacheControl, Paired: ev.RequestResponseStatus == "paired",
		FlowID: ev.FlowID, ServerIP: ev.DestinationIP}
	if ev.Status != nil {
		rec.Status = *ev.Status
	}
	if ev.DeclaredContentLength != nil {
		rec.DeclaredLength, rec.DeclaredKnown = *ev.DeclaredContentLength, true
	}
	if ev.BytesObserved != nil {
		rec.ObservedBytes, rec.PayloadKnown = *ev.BytesObserved, true
	}
	return rec
}

func (e *experiment) handleDomains(w http.ResponseWriter, r *http.Request) {
	e.writeJSON(w, map[string]any{"generated_at": time.Now().UTC(), "domains": e.ledger.Domains(),
		"attribution": e.attributor.Snapshot(), "sources": e.correlator.Snapshot(),
		"byte_layer_notes": []string{
			"download_tcp_payload_bytes is observed TCP payload of responses, not a file size",
			"IP-layer upload and download totals are measured at phase level, not per HTTP transaction",
			"unique and retransmitted payload totals come from TCP flow accounting, not from HTTP events",
			"domain names come from the strongest available evidence: HTTP Host, then ClientHello SNI, then a DNS answer inside its TTL",
		}})
}

func (e *experiment) handleAttribution(w http.ResponseWriter, r *http.Request) {
	serverIP := r.URL.Query().Get("server_ip")
	if serverIP == "" {
		http.Error(w, "server_ip query parameter required", http.StatusBadRequest)
		return
	}
	e.writeJSON(w, e.attributor.Attribute(r.URL.Query().Get("client_ip"), serverIP, time.Now().UTC()))
}

// handlePhases returns the phase timeline and the per-phase byte table. Each
// byte layer is reported separately so a reader can see which totals include
// headers and retransmissions and which are delivered protocol payload.
// handleReport returns the assembled report as JSON, and POST writes the report
// files so an operator can regenerate them after the run without re-reading raw
// packets.
// buildReport assembles the whole experiment result from live state: timeline,
// per-phase byte layers, HTTP analysis, resource record and the five loss layers.
func (e *experiment) buildReport() media.Report {
	e.mu.Lock()
	ended, integrityOK, integrityKnown := e.ended, e.integrityOK, e.integrityKnown
	problems := append([]string(nil), e.integrityProblems...)
	e.mu.Unlock()
	if ended.IsZero() {
		ended = time.Now()
	}
	c, w := e.capture, e.writer
	counters := e.collectorCounters()
	loss := media.LossLayers{AFPacketSocketDropped: counters.SocketDropped, AFPacketKnown: counters.SocketDroppedKnown,
		InterfaceDropped: counters.InterfaceDropped, InterfaceMissed: counters.InterfaceMissed,
		InterfaceErrors: counters.InterfaceErrors, InterfaceKnown: counters.InterfaceKnown,
		TCPRetransmissions: c.Retransmissions.Load(), TCPDuplicateSegments: c.DupRetransmissions.Load(),
		TCPWindowOverflows: counters.ReassemblyOverflows, TCPDiscardedBytes: counters.ReassemblyDiscarded,
		TCPTrailingAcks: c.TrailingAcks.Load(), QueueDropped: counters.QueueDropped, QueuePeak: int(counters.QueueMaxDepth),
		QueueCapacity: e.o.queueCapacity, SQLiteWriteErrors: counters.SQLiteWriteErrors, SQLitePruneErrors: w.PruneErrs.Load(),
		FramesTruncated: counters.FramesTruncated, TimestampsMissing: counters.TimestampsMissing,
		TimestampSource: c.TimestampSourceLabel()}
	if packets, _, _, _, ok := c.InterfaceStatisticsSinceStart(); ok {
		loss.InterfacePackets = packets
	}
	records := e.transactions.Records()
	ranges := e.phases.Ranges(ended)
	phaseTotals := e.accounting.Snapshot()
	domains := media.Analyze(records)
	paired, incomplete := 0, 0
	for _, rec := range records {
		if rec.Paired {
			paired++
		} else {
			incomplete++
		}
	}
	var integrity *bool
	if integrityKnown {
		value := integrityOK
		integrity = &value
	}
	samples := e.monitor.Samples()
	minMem, minMemKnown := media.MinAvailable(samples)
	latest, _ := e.monitor.Latest()
	report := media.Report{GeneratedAt: time.Now().UTC(), Experiment: media.ExperimentMeta{
		StartedAt: e.start, EndedAt: ended, Interface: e.o.iface, ClientIP: e.o.clientIP, ClientIPv6: e.o.clientIPv,
		ClientMAC: e.o.clientMAC, Ports: e.o.ports, DatabasePath: e.o.database, APIAddress: e.o.apiAddr,
		Samples: len(samples)},
		Integrity: integrity, IntegrityWhy: problems, StopReasons: e.reasons(), Loss: loss,
		Resource: media.ResourceRecord{Samples: len(samples), MonitorIntervalSeconds: e.o.monitorInterval.Seconds(),
			ClockJump: e.monitor.ClockJumpSeen(), Peak: e.monitor.Peak(), Latest: latest,
			MinMemAvailableBytes: minMem, MinMemKnown: minMemKnown},
		Limits: e.o.limits, Timeline: e.phases.Snapshot(), PhaseRanges: ranges, Phases: phaseTotals,
		Domains: domains, PhaseDomains: e.accounting.DomainsAcrossPhases(),
		Candidates: media.MergeCandidates(domains, media.SilentPhaseCandidates(ranges, phaseTotals)),
		Notes:      media.StandardNotes()}
	report.Transactions.Held = len(records)
	report.Transactions.Dropped = e.transactions.Dropped()
	report.Transactions.Paired, report.Transactions.Incomplete = paired, incomplete
	return report
}

func (e *experiment) handleReport(w http.ResponseWriter, r *http.Request) {
	report := e.buildReport()
	if r.Method == http.MethodGet {
		e.writeJSON(w, report)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	dir := e.o.reportDir
	if dir == "" {
		http.Error(w, "-report-dir is not configured, no files were written", http.StatusServiceUnavailable)
		return
	}
	path, files, err := media.WriteReport(dir, report, e.monitor.Samples())
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	e.writeJSON(w, map[string]any{"directory": path, "files": files, "generated_at": report.GeneratedAt})
}

func (e *experiment) handlePhases(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		e.writeJSON(w, map[string]any{"generated_at": time.Now().UTC(), "ranges": e.phases.Ranges(time.Now()),
			"phases": e.accounting.Snapshot(), "domains": e.accounting.DomainsAcrossPhases(),
			"timeline": e.phases.Snapshot(), "kernel_precise_boundaries": e.phases.KernelOnlyPhases(),
			"uncertain_boundaries": e.phases.UncertainRanges(),
			"timestamp_source":     e.capture.TimestampSourceLabel(),
			"byte_layer_notes": []string{
				"ip bytes include TCP and IP headers plus retransmissions and are not file sizes",
				"tcp payload bytes are only the bytes reassembly delivered, so a retransmission is not counted twice",
				"retransmission totals are aggregate per TCP flow and are not split per phase, because the split would be a guess",
				"bytes counted before a mark arrived stay in the phase they were observed in; boundaries never move backwards",
			}})
		return
	}
	e.markPhase(w, r)
}

// handleMark accepts a phase boundary from the operator tool.
func (e *experiment) handleMark(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	e.markPhase(w, r)
}

func (e *experiment) markPhase(w http.ResponseWriter, r *http.Request) {
	// POST marks a phase boundary. The boundary is snapped to the most recent
	// real packet arrival so the timeline uses packet time rather than the
	// instant the operator finished typing.
	phase := r.URL.Query().Get("phase")
	markAt := time.Now()
	boundary := markAt
	kernel := e.capture.KernelTimestampsActive()
	if raw := r.URL.Query().Get("packet_at"); raw != "" {
		at, err := time.Parse(time.RFC3339Nano, raw)
		if err != nil {
			http.Error(w, "packet_at must be RFC3339Nano", http.StatusBadRequest)
			return
		}
		boundary, kernel = at.UTC(), true
	} else {
		window := e.o.markSnapWindow
		if window <= 0 {
			window = 5 * time.Second
		}
		if snapped, ok := e.accounting.LastPacketBefore(markAt, window); ok {
			boundary = snapped
		} else {
			// Nothing was observed nearby, so this boundary is the operator's
			// wall clock and must not claim packet precision.
			kernel = false
		}
	}
	err := e.phases.Mark(phase, boundary, markAt, kernel, media.SourceManual)
	status := http.StatusOK
	if err != nil {
		status = http.StatusConflict
	}
	e.writeJSONStatus(w, map[string]any{"accepted": err == nil, "phase": phase, "boundary_at": boundary,
		"kernel_clock": kernel, "mark_at": markAt.UTC(), "error": errText(err),
		"mark_snap_window_seconds": e.o.markSnapWindow.Seconds(),
		"ranges":                   e.phases.Ranges(time.Now()), "rejected": e.phases.Snapshot()["rejected_marks"]}, status)
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func (e *experiment) handleMonitor(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	latest, have := e.monitor.Latest()
	peak := e.monitor.Peak()
	body := map[string]any{
		"running": e.isRunning(), "monitor_interval_seconds": e.o.monitorInterval.Seconds(),
		"samples_kept": len(e.monitor.Samples()), "clock_jump": e.monitor.ClockJumpSeen(),
		"latest": nil, "recent": e.monitor.Samples(), "peaks": peak,
		"limits":       e.o.limits,
		"stop_reasons": e.reasons(),
	}
	if have {
		body["latest"] = latest
	}
	e.writeJSON(w, body)
}

func (e *experiment) handleState(w http.ResponseWriter, r *http.Request) {
	e.mu.Lock()
	summary := e.summary
	e.mu.Unlock()
	c := e.capture
	e.writeJSON(w, map[string]any{
		"running": e.isRunning(), "started_at": e.start.UTC(), "interface": c.Interface,
		"client_ip": e.o.clientIP, "client_ipv6": e.o.clientIPv, "client_mac": e.o.clientMAC,
		"ports": e.o.ports, "stop_reasons": e.reasons(), "stopped": e.stoppedNow(),
		"phase_ranges": e.phases.Ranges(time.Now()), "phase_timeline": e.phases.Snapshot(),
		"timestamp_source": c.TimestampSourceLabel(), "kernel_timestamps": c.KernelTimestampsActive(),
		"capture_integrity": integrityValue(e), "integrity_problems": e.integrityProblems,
		"summary": summary,
		"counters": map[string]any{
			"received_packets": c.Receive.Load(), "socket_dropped": c.KernelDropped.Load(),
			"socket_dropped_available": c.DropAvailable.Load(), "queue_dropped": e.writer.Dropped.Load(),
			"sqlite_write_errors": e.writer.WriteErrs.Load(), "persisted_events": e.writer.Written.Load(),
			"incomplete_events": c.Incomplete.Load(), "reassembly_discarded_bytes": c.TCPDiscardedBytes.Load(),
			"reassembly_window_overflows": c.TCPWindowOverflows.Load(),
			"timestamps_missing":          c.TimestampsMissing.Load(), "timestamp_source": c.TimestampSourceLabel(),
		},
	})
}

func (e *experiment) writeJSON(w http.ResponseWriter, v any) { e.writeJSONStatus(w, v, http.StatusOK) }

func (e *experiment) writeJSONStatus(w http.ResponseWriter, v any, status int) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		e.logger.Error("api encode", "error", err)
	}
}

func (e *experiment) isRunning() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.running
}
func (e *experiment) stoppedNow() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.stopped
}
func (e *experiment) reasons() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]string(nil), e.stopReasons...)
}

// finish performs the shutdown order the experiment contract requires: stop
// receiving packets, stop accepting marks, drain the persistence queue, close
// the SQLite writes, then record why and whether the data is intact.
// setRunning publishes the experiment state honestly. It is turned on when the
// capture and monitor goroutines are live, and off by finish(); a process that
// never started must not report running, and a running one must not report idle.
func (e *experiment) setRunning(v bool) {
	e.mu.Lock()
	e.running = v
	e.mu.Unlock()
}

func (e *experiment) finish(reasons ...string) {
	e.mu.Lock()
	if e.stopped {
		e.mu.Unlock()
		return
	}
	e.stopped = true
	e.running = false
	e.stopReasons = append(e.stopReasons, reasons...)
	e.ended = time.Now()
	e.mu.Unlock()

	e.logger.Info("experiment stopping", "reasons", strings.Join(reasons, "; "))
	e.phases.AutoStop(e.ended, reasons)
	sample, _ := e.monitor.Latest()
	problems := append([]string(nil), reasons...)
	ok, all := media.Integrity(sample, problems)
	e.mu.Lock()
	e.integrityOK, e.integrityProblems, e.integrityKnown = ok, all, true
	e.summary = map[string]any{
		"duration_seconds":    e.ended.Sub(e.start).Seconds(),
		"peak":                e.monitor.Peak(),
		"received_packets":    e.capture.Receive.Load(),
		"persisted_events":    e.writer.Written.Load(),
		"queue_dropped":       e.writer.Dropped.Load(),
		"sqlite_write_errors": e.writer.WriteErrs.Load(),
		"socket_dropped":      e.capture.KernelDropped.Load(),
		"incomplete_events":   e.capture.Incomplete.Load(),
		"capture_integrity":   ok,
		"stop_reasons":        all,
		"phase_ranges":        e.phases.Ranges(e.ended),
		"phase_totals":        e.accounting.Snapshot(),
		"phase_timeline":      e.phases.Snapshot(),
	}
	e.mu.Unlock()

	if e.o.reportDir != "" {
		report := e.buildReport()
		path, files, err := media.WriteReport(e.o.reportDir, report, e.monitor.Samples())
		if err != nil {
			e.logger.Error("experiment report write failed", "error", err)
			return
		}
		e.logger.Info("experiment report written", "directory", path, "files", len(files))
		e.mu.Lock()
		e.summary["report_directory"] = path
		e.mu.Unlock()
	}
}

func run() error {
	var o options
	fs := flag.NewFlagSet("pinet-media", flag.ExitOnError)
	registerFlags(fs, &o)
	if o.database == "" || o.iface == "" || o.clientIP == "" || o.clientMAC == "" || o.keyFile == "" {
		return errors.New("-db, -interface, -client-ip, -client-mac and -key-file are required")
	}
	if err := o.limits.Validate(); err != nil {
		return err
	}
	apiAddr, err := validateAPISetAddress(o.apiAddr)
	if err != nil {
		return err
	}
	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	store, err := sqlite.Open(ctx, o.database)
	if err != nil {
		return err
	}
	defer store.Close()
	key, err := config.LoadHTTPAuditKey(o.keyFile)
	if err != nil {
		return err
	}
	clientIPv4, err := netip.ParseAddr(o.clientIP)
	if err != nil {
		return fmt.Errorf("client-ip: %w", err)
	}
	var clientIPv6 netip.Addr
	if o.clientIPv != "" {
		if clientIPv6, err = netip.ParseAddr(o.clientIPv); err != nil {
			return fmt.Errorf("client-ipv6: %w", err)
		}
	}
	mac, err := net.ParseMAC(o.clientMAC)
	if err != nil {
		return fmt.Errorf("client-mac: %w", err)
	}
	var ports []uint16
	for _, item := range strings.Split(o.ports, ",") {
		n, e := strconv.Atoi(strings.TrimSpace(item))
		if e != nil || n < 1 || n > 65535 {
			return fmt.Errorf("invalid port %q", item)
		}
		ports = append(ports, uint16(n))
	}
	if o.maxBuffer == 0 {
		o.maxBuffer = o.maxFlows * 2 * (2*o.windowBytes + o.historyBytes)
	}
	attributor := media.NewAttributor()
	ledger := media.NewTrafficLedger()
	correlator, err := media.NewCorrelator(o.dnsAPI, o.tlsAPI)
	if err != nil {
		return err
	}
	phases := media.NewPhaseLog()
	phases.AutoBaseline(time.Now())
	accounting := media.NewPhaseAccounting(phases)
	transactions := media.NewTransactionRing(o.reportTransactions)
	writer := telemetry.NewHTTPWriter(store, o.queueCapacity, o.batchSize, time.Duration(o.retentionDays)*24*time.Hour)
	if writer == nil {
		return errors.New("persistence writer unavailable")
	}
	capture := &linux.HTTPCapture{Interface: o.iface, ClientIPv4: clientIPv4.Unmap(), ClientIPv6: clientIPv6.Unmap(),
		ClientMAC: mac, Ports: ports, MaxFlows: o.maxFlows, WindowBytes: o.windowBytes, HistoryBytes: o.historyBytes,
		MaxBufferBytes: o.maxBuffer, IdleTimeout: time.Duration(o.idleSeconds) * time.Second,
		SocketBufferBytes: o.socketBuffer, Key: key,
		OnPacket: func(at time.Time, fromClient bool, n int) { accounting.AddPacket(at, fromClient, n) },
		OnBytes:  func(at time.Time, fromClient bool, n int) { accounting.AddPayload(at, fromClient, n) },
		Emit: func(ev telemetry.HTTPAuditEvent) {
			// A Host header is the strongest application-layer name available in
			// cleartext HTTP, so it is recorded at observation time and the
			// transaction is attributed before it reaches the queue.
			attributor.AddHTTPHost(ev.ClientIP, ev.DestinationIP, ev.Host, ev.Timestamp)
			attribution := recordTransaction(attributor, ledger, accounting, ev)
			transactions.Add(transactionRecord(phases, attribution, ev))
			writer.Submit(ev)
		}}
	if err := capture.Validate(); err != nil {
		return err
	}
	exp := &experiment{o: o, store: store, capture: capture, writer: writer, logger: logger, start: time.Now(),
		attributor: attributor, ledger: ledger, correlator: correlator, phases: phases, accounting: accounting,
		transactions: transactions}
	monitor, err := media.NewMonitor(o.monitorInterval, o.monitorSamples, exp.collectorCounters)
	if err != nil {
		return err
	}
	exp.monitor = monitor
	guard, err := media.NewGuard(o.limits, time.Now())
	if err != nil {
		return err
	}
	exp.guard = guard

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	go writer.Run(runCtx)
	go monitor.Run(runCtx)
	if correlator.Enabled() {
		go correlator.Run(runCtx, o.correlationInterval, attributor)
	}
	go func() {
		if err := capture.Run(runCtx); err != nil {
			logger.Error("capture stopped", "error", err)
			exp.finish("capture_error: " + err.Error())
			cancel()
		}
	}()

	server := &http.Server{Addr: apiAddr, ReadHeaderTimeout: 5 * time.Second}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/media/health", func(w http.ResponseWriter, r *http.Request) {
		exp.writeJSON(w, map[string]any{"status": "ok", "running": exp.isRunning()})
	})
	mux.HandleFunc("/api/media/domains", exp.handleDomains)
	mux.HandleFunc("/api/media/attribution", exp.handleAttribution)
	mux.HandleFunc("/api/media/phases", exp.handlePhases)
	mux.HandleFunc("/api/media/mark", exp.handleMark)
	mux.HandleFunc("/api/media/report", exp.handleReport)
	mux.HandleFunc("/api/media/monitor", exp.handleMonitor)
	mux.HandleFunc("/api/media/state", exp.handleState)
	// The same embedded Vue application serves the experiment panel, so the
	// operator sees the run at the experiment process address instead of only
	// through log output.
	mux.Handle("/", web.Handler())
	server.Handler = mux
	ln, err := net.Listen("tcp", apiAddr)
	if err != nil {
		return err
	}
	go func() {
		if err := server.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("api", "error", err)
		}
	}()

	// The guard is evaluated on every completed sample. A stalled sample loop
	// cannot hide the duration ceiling, which is also enforced by a timer.
	timer := time.NewTimer(o.limits.MaxDuration)
	defer timer.Stop()
	samples := make(chan media.Sample, 64)
	monitor.OnSample(func(s media.Sample) {
		select {
		case samples <- s:
		default:
		}
	})
	exp.setRunning(true)
	logger.Info("media experiment running", "interface", o.iface, "api", apiAddr, "db", o.database,
		"client_mac", o.clientMAC, "ports", o.ports, "max_duration", o.limits.MaxDuration)

	wait := func(reason string) {
		exp.finish(reason)
		cancel()
	}
	for {
		select {
		case <-ctx.Done():
			wait("signal_received")
		case <-timer.C:
			wait("max_duration_timer")
		case s := <-samples:
			if stopNow, reason := guard.Check(time.Now(), s); stopNow {
				wait(reason)
			}
		}
		if exp.stoppedNow() {
			break
		}
	}
	cancel()
	// Give the writer time to drain the queue it still holds.
	drainDone := make(chan struct{})
	go func() {
		for e := 0; e < 2; e++ {
			if writer.QueueLength() == 0 {
				break
			}
			time.Sleep(500 * time.Millisecond)
		}
		close(drainDone)
	}()
	select {
	case <-drainDone:
	case <-time.After(15 * time.Second):
		exp.mu.Lock()
		exp.integrityProblems = append(exp.integrityProblems, "persistence_drain_timeout")
		exp.integrityOK, exp.integrityKnown = false, true
		exp.mu.Unlock()
	}
	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer shutdownCancel()
	_ = server.Shutdown(shutdownCtx)

	exp.mu.Lock()
	summary := exp.summary
	exp.mu.Unlock()
	out, _ := json.MarshalIndent(map[string]any{"summary": summary}, "", "  ")
	fmt.Println(string(out))
	return nil
}

// integrityValue reports null until the experiment has actually evaluated the
// loss counters; an unevaluated experiment must not look intact or broken.
func integrityValue(e *experiment) any {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.integrityKnown {
		return nil
	}
	return e.integrityOK
}

// collectorCounters is kept free of the experiment struct so the monitor source
// can be built before the experiment object exists.
func collectorCounters(c *linux.HTTPCapture, w *telemetry.HTTPWriter, queueCapacity int) media.CollectorCounters {
	out := media.CollectorCounters{ActiveFlows: c.ActiveFlows.Load(), FramesTruncated: c.Truncated.Load(),
		TimestampsMissing: c.TimestampsMissing.Load(), IncompleteEvents: c.Incomplete.Load(),
		ReassemblyDiscarded: c.TCPDiscardedBytes.Load(), ReassemblyOverflows: c.TCPWindowOverflows.Load(),
		QueueCapacity: uint64(queueCapacity)}
	if c.DropAvailable.Load() {
		out.SocketDropped, out.SocketDroppedKnown = c.KernelDropped.Load(), true
	}
	if _, dropped, missed, errs, ok := c.InterfaceStatisticsSinceStart(); ok {
		out.InterfaceDropped, out.InterfaceMissed, out.InterfaceErrors, out.InterfaceKnown = dropped, missed, errs, true
	}
	if w != nil {
		out.QueueDepth, out.QueueMaxDepth, out.QueueDropped = uint64(w.QueueLength()), uint64(w.QueueMax()), w.Dropped.Load()
		out.SQLiteWriteErrors = w.WriteErrs.Load()
		out.ActiveTransactions = 0
	}
	return out
}
