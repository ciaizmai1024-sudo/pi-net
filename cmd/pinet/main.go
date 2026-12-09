package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"pinet/adapters/linux"
	"pinet/adapters/sqlite"
	"pinet/internal/api"
	"pinet/internal/config"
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

func run(ctx context.Context, cfg config.Config, logger *slog.Logger) error {
	var store *sqlite.Store
	var metricStore storage.Metrics
	var policyManager *policy.Manager
	if cfg.PolicyFile != "" {
		var err error
		policyManager, err = policy.OpenManager(cfg.PolicyFile)
		if err != nil {
			return fmt.Errorf("load AP policy: %w", err)
		}
		logger.Info("AP policy loaded in dry-run mode", "rules", len(policyManager.Snapshot().Policy().Rules))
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
	server := &http.Server{
		Handler: api.RestrictCIDRs(
			api.NewRateLimiter(120, time.Minute, 4096).Middleware(api.NewHandlerWithPolicy(linux.SystemProvider{}, linux.InterfaceProvider{}, apClients, activeConnections, dnsCapture, metricStore, policyManager, logger)),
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
