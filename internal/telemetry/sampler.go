// Package telemetry samples host resources into bounded persistent history.
package telemetry

import (
	"context"
	"log/slog"
	"time"

	"pinet/internal/storage"
	"pinet/internal/system"
)

type Sampler struct {
	Provider system.Provider
	Store    storage.Metrics
	Interval time.Duration
	Logger   *slog.Logger
}

func (s Sampler) Run(ctx context.Context) {
	interval := s.Interval
	if interval <= 0 {
		interval = time.Minute
	}
	logger := s.Logger
	if logger == nil {
		logger = slog.Default()
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	var previous *system.Snapshot
	sample := func() {
		current, err := s.Provider.Snapshot(ctx)
		if err != nil {
			logger.Warn("telemetry sample failed", "error", err)
			return
		}
		var cpu *float64
		if previous != nil {
			cpu = cpuPercent(previous.CPUCounters, current.CPUCounters)
		}
		row := storage.MetricSample{Timestamp: time.Now().UTC(), CPUUsagePercent: cpu, MemoryTotalBytes: current.MemoryTotalBytes, MemoryAvailableBytes: current.MemoryAvailableBytes, DiskTotalBytes: current.DiskTotalBytes, DiskAvailableBytes: current.DiskAvailableBytes, CPUTemperatureC: current.CPUTemperatureC, CoreVoltageV: current.CoreVoltageV, PowerVoltageNominalV: current.PowerVoltageNominalV, UnderVoltageNow: current.UnderVoltageNow}
		if err := s.Store.InsertMetric(ctx, row); err != nil {
			logger.Warn("persist telemetry sample failed", "error", err)
		}
		previous = &current
	}
	sample()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			sample()
		}
	}
}

func cpuPercent(before, after system.CPUCounters) *float64 {
	total := func(c system.CPUCounters) uint64 {
		return c.User + c.Nice + c.System + c.Idle + c.IOWait + c.IRQ + c.SoftIRQ + c.Steal
	}
	idle := func(c system.CPUCounters) uint64 { return c.Idle + c.IOWait }
	oldTotal, newTotal := total(before), total(after)
	oldIdle, newIdle := idle(before), idle(after)
	if newTotal <= oldTotal || newIdle < oldIdle {
		return nil
	}
	totalDelta, idleDelta := newTotal-oldTotal, newIdle-oldIdle
	value := 100 * (1 - float64(idleDelta)/float64(totalDelta))
	if value < 0 {
		value = 0
	}
	if value > 100 {
		value = 100
	}
	return &value
}
