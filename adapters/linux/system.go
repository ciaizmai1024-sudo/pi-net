package linux

import (
	"bufio"
	"context"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"pinet/internal/system"
)

type SystemProvider struct {
	ProcStat      string
	ProcMeminfo   string
	RootPath      string
	ThermalRoot   string
	RegulatorRoot string
	VcgencmdPath  string
}

func (p SystemProvider) Snapshot(ctx context.Context) (system.Snapshot, error) {
	if err := ctx.Err(); err != nil {
		return system.Snapshot{}, err
	}
	stat := p.ProcStat
	if stat == "" {
		stat = "/proc/stat"
	}
	mem := p.ProcMeminfo
	if mem == "" {
		mem = "/proc/meminfo"
	}
	root := p.RootPath
	if root == "" {
		root = "/"
	}
	cpu, err := readCPU(stat)
	if err != nil {
		return system.Snapshot{}, fmt.Errorf("read CPU counters: %w", err)
	}
	total, available, err := readMemory(mem)
	if err != nil {
		return system.Snapshot{}, fmt.Errorf("read memory: %w", err)
	}
	var fs syscall.Statfs_t
	if err := syscall.Statfs(root, &fs); err != nil {
		return system.Snapshot{}, fmt.Errorf("read filesystem: %w", err)
	}
	hostname, err := os.Hostname()
	if err != nil {
		return system.Snapshot{}, fmt.Errorf("read hostname: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return system.Snapshot{}, err
	}
	tempRoot := p.ThermalRoot
	if tempRoot == "" {
		tempRoot = "/sys/class/thermal"
	}
	temperature := readCPUTemperature(tempRoot)
	voltage := readCoreVoltage(ctx, p.VcgencmdPath)
	regulatorRoot := p.RegulatorRoot
	if regulatorRoot == "" {
		regulatorRoot = "/sys/class/regulator"
	}
	nominalVoltage := readNominalSupplyVoltage(regulatorRoot)
	undervoltageNow, undervoltageHistory := readUndervoltage(ctx, p.VcgencmdPath)
	blockSize := uint64(fs.Bsize)
	return system.Snapshot{Hostname: hostname, OS: runtime.GOOS, Architecture: runtime.GOARCH, CPUs: runtime.NumCPU(), CPUCounters: cpu, CPUTemperatureC: temperature, CoreVoltageV: voltage, PowerVoltageNominalV: nominalVoltage, UnderVoltageNow: undervoltageNow, UnderVoltageOccurred: undervoltageHistory, MemoryTotalBytes: total, MemoryAvailableBytes: available, DiskTotalBytes: fs.Blocks * blockSize, DiskAvailableBytes: fs.Bavail * blockSize}, nil
}

func readCPU(path string) (system.CPUCounters, error) {
	f, err := os.Open(path)
	if err != nil {
		return system.CPUCounters{}, err
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) == 0 || fields[0] != "cpu" {
			continue
		}
		if len(fields) < 5 {
			return system.CPUCounters{}, fmt.Errorf("malformed aggregate CPU counters")
		}
		values := make([]uint64, 8)
		for i := 1; i < len(fields) && i <= 8; i++ {
			values[i-1], err = strconv.ParseUint(fields[i], 10, 64)
			if err != nil {
				return system.CPUCounters{}, fmt.Errorf("parse CPU field %d: %w", i, err)
			}
		}
		return system.CPUCounters{User: values[0], Nice: values[1], System: values[2], Idle: values[3], IOWait: values[4], IRQ: values[5], SoftIRQ: values[6], Steal: values[7]}, nil
	}
	if err := scanner.Err(); err != nil {
		return system.CPUCounters{}, err
	}
	return system.CPUCounters{}, fmt.Errorf("aggregate CPU counters missing")
}

// readCPUTemperature reads the kernel thermal zone; missing sensors are reported as unavailable.
func readCPUTemperature(root string) *float64 {
	zones, err := filepath.Glob(filepath.Join(root, "thermal_zone*"))
	if err != nil {
		return nil
	}
	for _, zone := range zones {
		kind, err := os.ReadFile(filepath.Join(zone, "type"))
		if err != nil {
			continue
		}
		if strings.TrimSpace(string(kind)) != "cpu-thermal" && strings.TrimSpace(string(kind)) != "x86_pkg_temp" {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(zone, "temp"))
		if err != nil {
			continue
		}
		milli, err := strconv.ParseInt(strings.TrimSpace(string(raw)), 10, 64)
		if err != nil || milli < -100000 || milli > 250000 {
			continue
		}
		value := float64(milli) / 1000
		return &value
	}
	return nil
}

// readCoreVoltage uses Raspberry Pi firmware's read-only voltage query. It is
// optional; no process is invoked if the fixed system binary is absent.
func readCoreVoltage(ctx context.Context, binary string) *float64 {
	if binary == "" {
		binary = "/usr/bin/vcgencmd"
	}
	info, err := os.Stat(binary)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0111 == 0 {
		return nil
	}
	commandCtx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()
	output, err := exec.CommandContext(commandCtx, binary, "measure_volts", "core").Output()
	if err != nil {
		return nil
	}
	text := strings.TrimSpace(string(output))
	if !strings.HasPrefix(text, "volt=") || !strings.HasSuffix(text, "V") {
		return nil
	}
	value, err := strconv.ParseFloat(strings.TrimSuffix(strings.TrimPrefix(text, "volt="), "V"), 64)
	if err != nil || math.IsNaN(value) || math.IsInf(value, 0) || value < 0.1 || value > 5 {
		return nil
	}
	return &value
}

// readNominalSupplyVoltage reports the regulator's configured nominal value;
// this fixed regulator does not measure the physical PSU input voltage.
func readNominalSupplyVoltage(root string) *float64 {
	regulators, err := filepath.Glob(filepath.Join(root, "regulator*"))
	if err != nil {
		return nil
	}
	for _, regulator := range regulators {
		name, err := os.ReadFile(filepath.Join(regulator, "name"))
		if err != nil || strings.TrimSpace(string(name)) != "5v0" {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(regulator, "microvolts"))
		if err != nil {
			continue
		}
		microvolts, err := strconv.ParseUint(strings.TrimSpace(string(raw)), 10, 64)
		if err != nil || microvolts < 1000000 || microvolts > 20000000 {
			continue
		}
		value := float64(microvolts) / 1000000
		return &value
	}
	return nil
}

// readUndervoltage queries firmware current and latched undervoltage flags.
func readUndervoltage(ctx context.Context, binary string) (*bool, *bool) {
	if binary == "" {
		binary = "/usr/bin/vcgencmd"
	}
	info, err := os.Stat(binary)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0111 == 0 {
		return nil, nil
	}
	commandCtx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()
	output, err := exec.CommandContext(commandCtx, binary, "get_throttled").Output()
	if err != nil {
		return nil, nil
	}
	value, err := parseThrottled(string(output))
	if err != nil {
		return nil, nil
	}
	now := value&1 != 0
	history := value&(1<<16) != 0
	return &now, &history
}

func parseThrottled(output string) (uint64, error) {
	text := strings.TrimSpace(output)
	if !strings.HasPrefix(text, "throttled=0x") {
		return 0, fmt.Errorf("invalid throttled response")
	}
	value, err := strconv.ParseUint(strings.TrimPrefix(text, "throttled=0x"), 16, 32)
	if err != nil {
		return 0, fmt.Errorf("parse throttled flags: %w", err)
	}
	return value, nil
}

func readMemory(path string) (uint64, uint64, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, 0, err
	}
	defer f.Close()
	var total, available, free, buffers, cached uint64
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 2 {
			continue
		}
		target := (*uint64)(nil)
		switch strings.TrimSuffix(fields[0], ":") {
		case "MemTotal":
			target = &total
		case "MemAvailable":
			target = &available
		case "MemFree":
			target = &free
		case "Buffers":
			target = &buffers
		case "Cached":
			target = &cached
		default:
			continue
		}
		value, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil {
			return 0, 0, fmt.Errorf("parse %s: %w", fields[0], err)
		}
		if len(fields) > 2 && fields[2] != "kB" {
			return 0, 0, fmt.Errorf("unexpected unit for %s", fields[0])
		}
		*target = value * 1024
	}
	if err := scanner.Err(); err != nil {
		return 0, 0, err
	}
	if total == 0 {
		return 0, 0, fmt.Errorf("MemTotal missing")
	}
	if available == 0 {
		available = free + buffers + cached
	}
	return total, available, nil
}
