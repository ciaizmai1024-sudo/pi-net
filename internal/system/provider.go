// Package system defines platform-neutral host resource observations.
package system

import "context"

type CPUCounters struct {
	User    uint64 `json:"user"`
	Nice    uint64 `json:"nice"`
	System  uint64 `json:"system"`
	Idle    uint64 `json:"idle"`
	IOWait  uint64 `json:"iowait"`
	IRQ     uint64 `json:"irq"`
	SoftIRQ uint64 `json:"softirq"`
	Steal   uint64 `json:"steal"`
}

type Snapshot struct {
	Hostname             string      `json:"hostname"`
	OS                   string      `json:"os"`
	Architecture         string      `json:"architecture"`
	CPUs                 int         `json:"cpus"`
	CPUCounters          CPUCounters `json:"cpu_counters"`
	CPUTemperatureC      *float64    `json:"cpu_temperature_c"`
	CoreVoltageV         *float64    `json:"core_voltage_v"`
	PowerVoltageNominalV *float64    `json:"power_voltage_nominal_v"`
	UnderVoltageNow      *bool       `json:"under_voltage_now"`
	UnderVoltageOccurred *bool       `json:"under_voltage_occurred"`
	MemoryTotalBytes     uint64      `json:"memory_total_bytes"`
	MemoryAvailableBytes uint64      `json:"memory_available_bytes"`
	DiskTotalBytes       uint64      `json:"disk_total_bytes"`
	DiskAvailableBytes   uint64      `json:"disk_available_bytes"`
}

type Provider interface {
	Snapshot(context.Context) (Snapshot, error)
}
