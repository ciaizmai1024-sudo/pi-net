package storage

import (
	"context"
	"time"
)

type MetricSample struct {
	Timestamp            time.Time `json:"timestamp"`
	CPUUsagePercent      *float64  `json:"cpu_usage_percent,omitempty"`
	MemoryTotalBytes     uint64    `json:"memory_total_bytes"`
	MemoryAvailableBytes uint64    `json:"memory_available_bytes"`
	DiskTotalBytes       uint64    `json:"disk_total_bytes"`
	DiskAvailableBytes   uint64    `json:"disk_available_bytes"`
	CPUTemperatureC      *float64  `json:"cpu_temperature_c,omitempty"`
	CoreVoltageV         *float64  `json:"core_voltage_v,omitempty"`
	PowerVoltageNominalV *float64  `json:"power_voltage_nominal_v,omitempty"`
	UnderVoltageNow      *bool     `json:"under_voltage_now,omitempty"`
}

type Metrics interface {
	InsertMetric(context.Context, MetricSample) error
	MetricsSince(context.Context, time.Time, int) ([]MetricSample, error)
}
