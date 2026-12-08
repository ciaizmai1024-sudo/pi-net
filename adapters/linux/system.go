package linux

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
	"syscall"

	"pinet/internal/system"
)

type SystemProvider struct {
	ProcStat    string
	ProcMeminfo string
	RootPath    string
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
	blockSize := uint64(fs.Bsize)
	return system.Snapshot{Hostname: hostname, OS: runtime.GOOS, Architecture: runtime.GOARCH, CPUs: runtime.NumCPU(), CPUCounters: cpu, MemoryTotalBytes: total, MemoryAvailableBytes: available, DiskTotalBytes: fs.Blocks * blockSize, DiskAvailableBytes: fs.Bavail * blockSize}, nil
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
