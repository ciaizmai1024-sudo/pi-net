package main

import (
	"context"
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
	"sync/atomic"
	"syscall"
	"time"

	"pinet/adapters/linux"
	"pinet/adapters/sqlite"
	"pinet/internal/api"
	"pinet/internal/config"
	"pinet/internal/dnsfilter"
	"pinet/internal/firewall"
	"pinet/internal/management"
	"pinet/internal/policy"
	"pinet/internal/storage"
	"pinet/internal/telemetry"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	cfg, err := config.Parse(os.Args[1:], os.Stderr)
	if errors.Is(err, flag.ErrHelp) {
		return
	}
	if err != nil {
		logger.Error("invalid configuration", "error", err)
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, cfg, logger); err != nil {
		logger.Error("server failed", "error", err)
		os.Exit(1)
	}
}

func domainFilterPort(address string) string {
	_, port, err := net.SplitHostPort(address)
	if err != nil {
		return "15353"
	}
	return port
}

func run(ctx context.Context, cfg config.Config, logger *slog.Logger) error {
	if cfg.ConntrackAccounting {
		accounting := &linux.ConntrackAccounting{}
		if err := accounting.Start(); err != nil {
			return err
		}
		defer func() {
			if err := accounting.Close(); err != nil {
				logger.Error("restore conntrack accounting setting", "error", err)
			}
		}()
		logger.Info("conntrack flow byte/packet accounting enabled", "scope", "kernel namespace", "packet_policy_changed", false)
	}
	var store *sqlite.Store
	var metricStore storage.Metrics
	var policyManager *policy.Manager
	if cfg.PolicyFile != "" {
		var err error
		policyManager, err = policy.OpenManager(cfg.PolicyFile)
		if err != nil {
			return fmt.Errorf("load AP policy: %w", err)
		}
		if cfg.EnforceMAC {
			logger.Info("AP MAC policy loaded for hostapd enforcement", "rules", len(policyManager.Snapshot().Policy().Rules))
		} else {
			logger.Info("AP policy loaded in dry-run mode", "rules", len(policyManager.Snapshot().Policy().Rules))
		}
	}
	if cfg.DatabasePath != "" {
		var err error
		store, err = sqlite.Open(ctx, cfg.DatabasePath)
		if err != nil {
			return fmt.Errorf("open settings database: %w", err)
		}
		defer store.Close()
		metricStore = store
		logger.Info("SQLite settings store initialized")
		go (telemetry.Sampler{Provider: linux.SystemProvider{}, Store: store, Interval: time.Minute, Logger: logger}).Run(ctx)
	}
	var apClients *linux.DHCPLeaseClientProvider
	var activeConnections *linux.ConntrackProvider
	var dnsCapture *linux.DNSCapture
	if cfg.DNSCaptureInterface != "" {
		dnsCapture = linux.NewDNSCapture(cfg.DNSCaptureInterface, 1000)
	}
	if cfg.HostapdControlDir != "" {
		stations := &linux.HostapdClientProvider{CLIPath: cfg.HostapdCLI, ControlDir: cfg.HostapdControlDir, Interface: cfg.APInterface}
		apClients = &linux.DHCPLeaseClientProvider{Stations: stations, LeasePath: cfg.DHCPLeaseFile, Interface: cfg.APInterface, Neighbors: linux.NetlinkIPv6NeighborProvider{}}
		activeConnections = &linux.ConntrackProvider{Clients: apClients}
	}
	var macEnforcer api.PolicyEnforcer
	if cfg.EnforceMAC {
		macEnforcer = &linux.HostapdACLEnforcer{CLIPath: cfg.HostapdCLI, ControlDir: cfg.HostapdControlDir, Interface: cfg.APInterface, AcceptFile: "/var/lib/pinet/hostapd_accept_mac", DenyFile: "/var/lib/pinet/hostapd_deny_mac", ModeFile: "/var/lib/pinet/hostapd_macaddr_acl"}
		if err := macEnforcer.Apply(ctx, policyManager.Snapshot().Policy()); err != nil {
			return fmt.Errorf("apply AP MAC policy to hostapd: %w", err)
		}
		logger.Info("AP MAC association enforcement active", "mode", policyManager.Snapshot().Policy().APMode, "rules", len(policyManager.Snapshot().Policy().Rules))
	}
	var domainFilter *dnsfilter.Server
	var dnsRedirect firewall.Provider
	if cfg.EnforceDomains || cfg.DNSFilterOnly {
		var err error
		domainFilter, err = dnsfilter.New(policyManager, cfg.DomainFilterUpstreams)
		if err != nil {
			return fmt.Errorf("create domain DNS filter: %w", err)
		}
		if err = domainFilter.Listen(cfg.DomainFilterAddress); err != nil {
			return err
		}
		if cfg.EnforceDomains {
			clientCIDR := cfg.DomainFilterCIDR
			if cfg.DomainFilterClientIP != "" {
				clientCIDR = cfg.DomainFilterClientIP + "/32"
			}
			if cfg.FirewallBackend == "nft" {
				prefix, parseErr := netip.ParsePrefix(clientCIDR)
				if parseErr != nil {
					domainFilter.Close()
					return fmt.Errorf("invalid nft client prefix: %w", parseErr)
				}
				port, parseErr := strconv.ParseUint(domainFilterPort(cfg.DomainFilterAddress), 10, 16)
				if parseErr != nil {
					domainFilter.Close()
					return fmt.Errorf("invalid nft listener port: %w", parseErr)
				}
				dnsRedirect = &linux.NFTDNSRedirect{Interface: cfg.APInterface, Table: "pinet", IPv4Prefix: prefix, Port: uint16(port)}
			} else {
				dnsRedirect = linux.NewDNSRedirect(cfg.APInterface, clientCIDR, domainFilterPort(cfg.DomainFilterAddress))
			}
			if err = dnsRedirect.Apply(ctx); err != nil {
				domainFilter.Close()
				return fmt.Errorf("install AP DNS redirect: %w", err)
			}
			defer func() {
				if err := dnsRedirect.Close(); err != nil {
					logger.Error("remove AP DNS redirect", "error", err)
				}
			}()
		}
		go domainFilter.Serve(ctx)
		defer domainFilter.Close()
		logger.Info("domain DNS filter started", "listen", cfg.DomainFilterAddress, "redirect_active", cfg.EnforceDomains, "upstreams", cfg.DomainFilterUpstreams)
	}
	var tlsWriter *telemetry.TLSWriter
	var tlsCapture *linux.TLSCapture
	tlsStats := func() map[string]any {
		stats := map[string]any{"capture_configured": tlsCapture != nil, "received_packets": nil, "kernel_drops": nil, "rejected_frames": nil, "capture_errors": nil, "emitted_events": nil, "queue_depth": nil, "queue_drops": nil, "sqlite_writes": nil, "sqlite_write_failures": nil, "active_flows": nil, "buffered_bytes": nil}
		if tlsCapture != nil {
			stats["interface"] = tlsCapture.Interface
			stats["client_ip"] = tlsCapture.ClientIP.String()
			stats["client_mac"] = tlsCapture.ClientMAC.String()
			stats["destination_port"] = tlsCapture.DestinationPort
			if started := tlsCapture.StartedUnixNano.Load(); started != 0 {
				stats["capture_started_at"] = time.Unix(0, started).UTC()
			}
			if tlsCapture.DropStatsAvailable.Load() {
				stats["kernel_drops"] = tlsCapture.KernelDropped.Load()
			}
			stats["capture_running"] = tlsCapture.Running.Load()
			if tlsCapture.Running.Load() {
				stats["active_flows"] = tlsCapture.ActiveFlows.Load()
				stats["buffered_bytes"] = tlsCapture.PrefixBytes.Load()
			}
			stats["received_packets"] = tlsCapture.Received.Load()
			stats["rejected_frames"] = tlsCapture.Rejected.Load()
			stats["capture_errors"] = tlsCapture.Errors.Load()
			stats["emitted_events"] = tlsCapture.Emitted.Load()
		}
		if tlsWriter != nil {
			stats["queue_depth"] = tlsWriter.QueueLength()
			stats["queue_drops"] = tlsWriter.Dropped.Load()
			stats["sqlite_writes"] = tlsWriter.Written.Load()
			stats["sqlite_write_failures"] = tlsWriter.WriteErrors.Load()
		}
		return stats
	}
	var httpWriter *telemetry.HTTPWriter
	var httpCapture *linux.HTTPCapture
	var httpKey []byte
	if cfg.HTTPCaptureInterface != "" {
		if store == nil {
			return fmt.Errorf("HTTP capture requires -db so audit metadata can be persisted")
		}
		key, err := config.LoadHTTPAuditKey(cfg.HTTPAuditKeyFile)
		if err != nil {
			return err
		}
		httpKey = key
		var clientIPv4, clientIPv6 netip.Addr
		if cfg.HTTPCaptureClientIP != "" {
			a, e := netip.ParseAddr(cfg.HTTPCaptureClientIP)
			if e != nil {
				return fmt.Errorf("HTTP capture client IPv4: %w", e)
			}
			clientIPv4 = a.Unmap()
		}
		if cfg.HTTPCaptureClientIPv6 != "" {
			a, e := netip.ParseAddr(cfg.HTTPCaptureClientIPv6)
			if e != nil {
				return fmt.Errorf("HTTP capture client IPv6: %w", e)
			}
			clientIPv6 = a
		}
		var ports []uint16
		for _, item := range strings.Split(cfg.HTTPCapturePorts, ",") {
			n, e := strconv.Atoi(strings.TrimSpace(item))
			if e != nil || n < 1 || n > 65535 {
				return fmt.Errorf("invalid HTTP capture port %q", item)
			}
			ports = append(ports, uint16(n))
		}
		clientMAC, e := net.ParseMAC(cfg.HTTPCaptureClientMAC)
		if e != nil || len(clientMAC) != 6 {
			return fmt.Errorf("HTTP capture client MAC: %v", e)
		}
		writer := telemetry.NewHTTPWriter(store, cfg.HTTPCaptureQueueCapacity, cfg.HTTPCaptureBatchSize, time.Duration(cfg.HTTPRetentionDays)*24*time.Hour)
		if writer == nil {
			return fmt.Errorf("HTTP audit persistence unavailable")
		}
		httpWriter = writer
		capture := &linux.HTTPCapture{Interface: cfg.HTTPCaptureInterface, ClientIPv4: clientIPv4, ClientIPv6: clientIPv6, ClientMAC: clientMAC, Ports: ports, MaxFlows: cfg.HTTPCaptureMaxFlows, WindowBytes: cfg.HTTPCaptureWindowBytes, HistoryBytes: cfg.HTTPCaptureHistoryBytes, MaxBufferBytes: cfg.HTTPCaptureMaxBufferBytes, IdleTimeout: time.Duration(cfg.HTTPCaptureIdleSeconds) * time.Second, SocketBufferBytes: cfg.HTTPCaptureSocketBuffer, Key: key, Emit: func(event telemetry.HTTPAuditEvent) {
			httpWriter.Submit(event)
		}}
		if err = capture.Validate(); err != nil {
			return err
		}
		httpCapture = capture
		logger.Info("HTTP audit capture configured", "interface", cfg.HTTPCaptureInterface, "ports", cfg.HTTPCapturePorts, "retention_days", cfg.HTTPRetentionDays)
	}
	var persistedCache sqlite.HTTPStatusCounts
	var persistedCacheAt time.Time
	var persistedErr error
	httpStats := func() map[string]any {
		stats := map[string]any{"capture_configured": httpCapture != nil, "collector_running": nil, "capture_interface": nil, "active_flows": nil, "packet_dropped": nil, "packet_dropped_available": false, "received_packets": nil, "rejected_frames": nil, "non_http_packets": nil, "direction_uncertain": nil, "capture_errors": nil, "flow_limit_rejections": nil, "tcp_buffered_bytes": nil, "queue_depth": nil, "queue_max_depth": nil, "queue_dropped": nil, "sqlite_write_errors": nil, "sqlite_write_batches": nil, "sqlite_write_latency_ms": nil, "total_http_transactions": nil, "parsed_requests": nil, "parsed_responses": nil, "unmatched_responses": nil, "incomplete_transactions": nil, "tcp_retransmissions": nil, "tcp_duplicate_retransmissions": nil, "tcp_unverifiable_retransmissions": nil, "tcp_overlap_conflicts": nil, "key_configured": httpKey != nil,
			"tcp_window_overflows": nil, "tcp_direct_segments": nil, "tcp_buffered_segments": nil, "tcp_discarded_bytes": nil,
			"frames_truncated": nil, "packet_timestamps_missing": nil, "packet_timestamp_source": nil,
			"batch_receive": nil, "batch_slots": nil, "batch_frame_buffers_bytes": nil, "socket_buffer_requested_bytes": nil,
			"socket_buffer_effective_bytes": nil, "socket_buffer_forced": nil, "interface_statistics_available": false}
		if httpCapture != nil {
			stats["capture_interface"] = httpCapture.Interface
			stats["capture_client_ip"] = cfg.HTTPCaptureClientIP
			stats["capture_client_ipv6"] = cfg.HTTPCaptureClientIPv6
			stats["capture_client_mac"] = cfg.HTTPCaptureClientMAC
			stats["capture_ports"] = cfg.HTTPCapturePorts
			stats["queue_capacity"] = cfg.HTTPCaptureQueueCapacity
			stats["batch_size"] = cfg.HTTPCaptureBatchSize
			stats["max_flows"] = cfg.HTTPCaptureMaxFlows
			stats["socket_buffer_bytes"] = cfg.HTTPCaptureSocketBuffer
			stats["retention_days"] = cfg.HTTPRetentionDays
			stats["collector_running"] = httpCapture.Running.Load()
			if started := httpCapture.StartedUnixNano.Load(); started != 0 {
				stats["capture_started_at"] = time.Unix(0, started).UTC()
			}
			if httpCapture.DropAvailable.Load() {
				stats["packet_dropped"] = httpCapture.KernelDropped.Load()
				stats["packet_dropped_available"] = true
			}
			if packets, dropped, missed, errs, ok := httpCapture.InterfaceStatisticsSinceStart(); ok {
				stats["interface_rx_packets_since_start"] = packets
				stats["interface_rx_dropped_since_start"] = dropped
				stats["interface_rx_missed_errors_since_start"] = missed
				stats["interface_rx_errors_since_start"] = errs
				stats["interface_statistics_available"] = true
			}
			stats["received_packets"] = httpCapture.Receive.Load()
			stats["rejected_frames"] = httpCapture.Rejected.Load()
			stats["non_http_packets"] = httpCapture.NonHTTP.Load()
			stats["direction_uncertain"] = httpCapture.DirectionUncertain.Load()
			stats["trailing_acks_untracked"] = httpCapture.TrailingAcks.Load()
			stats["capture_errors"] = httpCapture.Errors.Load()
			stats["flow_limit_rejections"] = httpCapture.FlowLimitRejected.Load()
			stats["total_http_transactions"] = httpCapture.Emitted.Load()
			stats["active_flows"] = httpCapture.ActiveFlows.Load()
			stats["tcp_retransmissions"] = httpCapture.Retransmissions.Load()
			stats["tcp_duplicate_retransmissions"] = httpCapture.DupRetransmissions.Load()
			stats["tcp_unverifiable_retransmissions"] = httpCapture.Unverifiable.Load()
			stats["tcp_overlap_conflicts"] = httpCapture.OverlapConflicts.Load()
			stats["tcp_out_of_order_segments"] = httpCapture.OutOfOrder.Load()
			stats["tcp_aggregated_segments"] = httpCapture.Aggregated.Load()
			stats["tcp_stream_resets"] = httpCapture.StreamResets.Load()
			stats["tcp_stream_timeouts"] = httpCapture.StreamTimeouts.Load()
			stats["parsed_requests"] = httpCapture.ParsedRequests.Load()
			stats["parsed_responses"] = httpCapture.ParsedResponses.Load()
			stats["incomplete_transactions"] = httpCapture.Incomplete.Load()
			stats["tcp_buffered_bytes"] = httpCapture.BufferedBytes.Load()
			stats["tcp_window_overflows"] = httpCapture.TCPWindowOverflows.Load()
			stats["tcp_direct_segments"] = httpCapture.TCPDirectSegments.Load()
			stats["tcp_buffered_segments"] = httpCapture.TCPBufferedSegments.Load()
			stats["tcp_discarded_bytes"] = httpCapture.TCPDiscardedBytes.Load()
			stats["frames_truncated"] = httpCapture.Truncated.Load()
			stats["packet_timestamps_missing"] = httpCapture.TimestampsMissing.Load()
			stats["packet_timestamp_source"] = httpCapture.TimestampSourceLabel()
			stats["batch_receive"] = httpCapture.BatchReceive.Load()
			stats["batch_slots"] = linux.HTTPCaptureBatchSlots
			stats["batch_frame_buffers_bytes"] = httpCapture.FrameBuffersBytes.Load()
			stats["socket_buffer_requested_bytes"] = httpCapture.SocketBufferWant.Load()
			stats["socket_buffer_effective_bytes"] = httpCapture.SocketBufferSet.Load()
			stats["socket_buffer_forced"] = httpCapture.SocketBufferForced.Load()
		}
		if httpWriter != nil {
			p50, p95, p99 := httpWriter.Latency()
			stats["queue_depth"] = httpWriter.QueueLength()
			stats["queue_max_depth"] = httpWriter.QueueMax()
			stats["queue_dropped"] = httpWriter.Dropped.Load()
			stats["sqlite_write_errors"] = httpWriter.WriteErrs.Load()
			stats["sqlite_write_batches"] = httpWriter.Batches.Load()
			if p50 != nil {
				stats["sqlite_write_latency_ms"] = map[string]any{"p50": p50, "p95": p95, "p99": p99, "samples": "last 4096 batches"}
			}
		}
		if store != nil {
			// The persisted totals come from a SQLite aggregate query. Under
			// heavy write load that query can be slow, and a slow statistics
			// endpoint must not become the reason monitoring stops working:
			// the query is bounded and the last good values are served stale.
			queryCtx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
			counts, err := store.HTTPStatusCounts(queryCtx, time.Now().Add(-24*time.Hour), time.Now())
			cancel()
			if err == nil {
				persistedCache, persistedCacheAt, persistedErr = counts, time.Now(), nil
			} else {
				persistedErr = err
			}
			if !persistedCacheAt.IsZero() {
				stats["persisted_total"] = persistedCache.Total
				stats["persisted_paired"] = persistedCache.Paired
				stats["persisted_request_only"] = persistedCache.RequestOnly
				stats["persisted_incomplete"] = persistedCache.Incomplete
			}
			stats["persisted_counts_current"] = persistedErr == nil && !persistedCacheAt.IsZero()
			if persistedErr != nil && !persistedCacheAt.IsZero() {
				stats["persisted_counts_stale"] = true
				stats["persisted_counts_age_seconds"] = time.Since(persistedCacheAt).Round(time.Second).Seconds()
				stats["persisted_counts_error"] = "status aggregate query failed or exceeded 300ms"
			}
		}
		return stats
	}
	adapters := []management.Adapter{}
	for _, spec := range []struct {
		name, origin, probe string
		paths               map[string]string
	}{
		{"system", cfg.ManagementDNSOrigin, "snapshot", map[string]string{"snapshot": "/api/system"}},
		{"network", cfg.ManagementDNSOrigin, "interfaces", map[string]string{"interfaces": "/api/interfaces"}},
		{"dns", cfg.ManagementDNSOrigin, "queries", map[string]string{"queries": "/api/dns/queries"}},
		{"tls", cfg.ManagementTLSOrigin, "stats", map[string]string{"stats": "/api/tls/stats", "flows": "/api/tls/flows", "domains": "/api/tls/domains"}},
	} {
		a, err := management.NewLocalAdapter(spec.name, spec.origin, spec.probe, spec.paths)
		if err != nil {
			return fmt.Errorf("management %s adapter: %w", spec.name, err)
		}
		adapters = append(adapters, a)
	}
	adapters = append(adapters, management.NotImplemented("services"))
	server := &http.Server{
		Handler: api.RestrictCIDRs(
			api.NewRateLimiter(120, time.Minute, 4096).Middleware(management.Wrap(api.WithHTTPAudit(api.WithTLSAudit(api.NewHandlerWithPolicyEnforcer(linux.SystemProvider{}, linux.InterfaceProvider{}, apClients, activeConnections, dnsCapture, metricStore, policyManager, cfg.EnforceDomains, macEnforcer, logger), store, tlsStats), store, httpStats), adapters)),
			cfg.AllowedCIDRs,
		),
		ReadHeaderTimeout: 5 * time.Second,
		BaseContext:       func(net.Listener) context.Context { return ctx },
	}
	listeners := make([]net.Listener, 0, len(cfg.Addresses()))
	for _, address := range cfg.Addresses() {
		listener, err := net.Listen("tcp", address)
		if err != nil {
			for _, opened := range listeners {
				_ = opened.Close()
			}
			return fmt.Errorf("listen on %s: %w", address, err)
		}
		listeners = append(listeners, listener)
		logger.Info("development API listening", "address", listener.Addr().String())
	}
	if cfg.TLSCaptureInterface != "" {
		var writer *telemetry.TLSWriter
		if store != nil {
			writer = telemetry.NewTLSWriter(store, 1024, time.Duration(cfg.TLSRetentionDays)*24*time.Hour)
			tlsWriter = writer
			writerCtx, stopWriter := context.WithCancel(context.Background())
			writerDone := make(chan struct{})
			go func() { defer close(writerDone); writer.Run(writerCtx) }()
			defer func() {
				stopWriter()
				<-writerDone
				logger.Info("TLS persistence counters", "written", writer.Written.Load(), "write_errors", writer.WriteErrors.Load(), "dropped", writer.Dropped.Load())
			}()
		}
		clientIP, _ := netip.ParseAddr(cfg.TLSCaptureClientIP)
		clientMAC, _ := net.ParseMAC(cfg.TLSCaptureClientMAC)
		events := make(chan telemetry.TLSFlowEvent, 256)
		var dropped atomic.Uint64
		capture := &linux.TLSCapture{Interface: cfg.TLSCaptureInterface, ClientIP: clientIP.Unmap(), ClientMAC: clientMAC, DestinationPort: uint16(cfg.TLSCapturePort), Emit: func(event telemetry.TLSFlowEvent) {
			if writer != nil {
				writer.Submit(event)
			}
			select {
			case events <- event:
			default:
				dropped.Add(1)
			}
		}}
		go func() {
			for {
				select {
				case <-ctx.Done():
					return
				case event := <-events:
					logger.Info("experimental TLS observation", "event", event)
				}
			}
		}()
		tlsCapture = capture
		captureCtx, stopCapture := context.WithCancel(ctx)
		captureDone := make(chan struct{})
		go func() {
			defer close(captureDone)
			if err := capture.Run(captureCtx); err != nil && captureCtx.Err() == nil {
				logger.Error("TLS capture stopped", "error", err)
			}
			logger.Info("experimental TLS capture counters", "received", capture.Received.Load(), "rejected", capture.Rejected.Load(), "errors", capture.Errors.Load(), "emitted", capture.Emitted.Load(), "kernel_dropped", capture.KernelDropped.Load(), "event_queue_dropped", dropped.Load())
		}()
		defer func() { stopCapture(); <-captureDone }()
	}
	if dnsCapture != nil {
		go func() {
			if err := dnsCapture.Run(ctx); err != nil && ctx.Err() == nil {
				logger.Error("DNS packet capture stopped", "error", err)
			}
		}()
	}
	if httpCapture != nil {
		writerCtx, stopHTTPWriter := context.WithCancel(context.Background())
		writerDone := make(chan struct{})
		go func() { defer close(writerDone); httpWriter.Run(writerCtx) }()
		captureCtx, stopHTTPCapture := context.WithCancel(ctx)
		captureDone := make(chan struct{})
		go func() {
			defer close(captureDone)
			if err := httpCapture.Run(captureCtx); err != nil && captureCtx.Err() == nil {
				logger.Error("HTTP capture stopped", "error", err)
			}
			logger.Info("HTTP capture counters", "received", httpCapture.Receive.Load(), "rejected", httpCapture.Rejected.Load(), "non_http", httpCapture.NonHTTP.Load(), "direction_uncertain", httpCapture.DirectionUncertain.Load(), "errors", httpCapture.Errors.Load(), "emitted", httpCapture.Emitted.Load(), "kernel_dropped", httpCapture.KernelDropped.Load(), "flow_limit_rejections", httpCapture.FlowLimitRejected.Load())
		}()
		defer func() {
			stopHTTPCapture()
			<-captureDone
			stopHTTPWriter()
			<-writerDone
			logger.Info("HTTP persistence counters", "written", httpWriter.Written.Load(), "write_errors", httpWriter.WriteErrs.Load(), "queue_dropped", httpWriter.Dropped.Load())
		}()
	}
	done := make(chan error, len(listeners))
	for _, listener := range listeners {
		go func(l net.Listener) { done <- server.Serve(l) }(listener)
	}
	select {
	case err := <-done:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return fmt.Errorf("serve: %w", err)
	case <-ctx.Done():
		logger.Info("shutting down")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := server.Shutdown(shutdownCtx); err != nil {
			_ = server.Close()
			return fmt.Errorf("shutdown: %w", err)
		}
		err := <-done
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			return fmt.Errorf("serve: %w", err)
		}
		return nil
	}
}
