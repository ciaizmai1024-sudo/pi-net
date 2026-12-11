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
			api.NewRateLimiter(120, time.Minute, 4096).Middleware(management.Wrap(api.WithHTTPAudit(api.WithTLSAudit(api.NewHandlerWithPolicyEnforcer(linux.SystemProvider{}, linux.InterfaceProvider{}, apClients, activeConnections, dnsCapture, metricStore, policyManager, cfg.EnforceDomains, macEnforcer, logger), store, tlsStats), store), adapters)),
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
