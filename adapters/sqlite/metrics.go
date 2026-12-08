package sqlite

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"pinet/internal/storage"
)

var _ storage.Metrics = (*Store)(nil)

func (s *Store) InsertMetric(ctx context.Context, m storage.MetricSample) error {
	var cpu, temp, core, power any
	if m.CPUUsagePercent != nil {
		cpu = *m.CPUUsagePercent
	}
	if m.CPUTemperatureC != nil {
		temp = *m.CPUTemperatureC
	}
	if m.CoreVoltageV != nil {
		core = *m.CoreVoltageV
	}
	if m.PowerVoltageNominalV != nil {
		power = *m.PowerVoltageNominalV
	}
	var undervoltage any
	if m.UnderVoltageNow != nil {
		undervoltage = 0
		if *m.UnderVoltageNow {
			undervoltage = 1
		}
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin metric write: %w", err)
	}
	defer tx.Rollback()
	_, err = tx.ExecContext(ctx, `INSERT INTO metric_samples(sampled_at,cpu_usage,memory_total,memory_available,disk_total,disk_available,cpu_temperature,core_voltage,power_voltage_nominal,under_voltage) VALUES(?,?,?,?,?,?,?,?,?,?) ON CONFLICT(sampled_at) DO UPDATE SET cpu_usage=excluded.cpu_usage,memory_total=excluded.memory_total,memory_available=excluded.memory_available,disk_total=excluded.disk_total,disk_available=excluded.disk_available,cpu_temperature=excluded.cpu_temperature,core_voltage=excluded.core_voltage,power_voltage_nominal=excluded.power_voltage_nominal,under_voltage=excluded.under_voltage`, m.Timestamp.UnixMilli(), cpu, int64(m.MemoryTotalBytes), int64(m.MemoryAvailableBytes), int64(m.DiskTotalBytes), int64(m.DiskAvailableBytes), temp, core, power, undervoltage)
	if err != nil {
		return fmt.Errorf("insert metric: %w", err)
	}
	_, err = tx.ExecContext(ctx, `DELETE FROM metric_samples WHERE sampled_at < ?`, time.Now().Add(-30*24*time.Hour).UnixMilli())
	if err != nil {
		return fmt.Errorf("expire metrics: %w", err)
	}
	if err = tx.Commit(); err != nil {
		return fmt.Errorf("commit metric: %w", err)
	}
	return nil
}

func (s *Store) MetricsSince(ctx context.Context, since time.Time, limit int) ([]storage.MetricSample, error) {
	if limit <= 0 || limit > 12000 {
		limit = 12000
	}
	rows, err := s.db.QueryContext(ctx, `SELECT sampled_at,cpu_usage,memory_total,memory_available,disk_total,disk_available,cpu_temperature,core_voltage,power_voltage_nominal,under_voltage FROM metric_samples WHERE sampled_at>=? ORDER BY sampled_at ASC LIMIT ?`, since.UnixMilli(), limit)
	if err != nil {
		return nil, fmt.Errorf("query metrics: %w", err)
	}
	defer rows.Close()
	result := make([]storage.MetricSample, 0)
	for rows.Next() {
		var stamp, memTotal, memAvail, diskTotal, diskAvail int64
		var cpu, temp, core, power sql.NullFloat64
		var under sql.NullInt64
		if err := rows.Scan(&stamp, &cpu, &memTotal, &memAvail, &diskTotal, &diskAvail, &temp, &core, &power, &under); err != nil {
			return nil, fmt.Errorf("scan metrics: %w", err)
		}
		m := storage.MetricSample{Timestamp: time.UnixMilli(stamp).UTC(), MemoryTotalBytes: uint64(memTotal), MemoryAvailableBytes: uint64(memAvail), DiskTotalBytes: uint64(diskTotal), DiskAvailableBytes: uint64(diskAvail)}
		if cpu.Valid {
			m.CPUUsagePercent = &cpu.Float64
		}
		if temp.Valid {
			m.CPUTemperatureC = &temp.Float64
		}
		if core.Valid {
			m.CoreVoltageV = &core.Float64
		}
		if power.Valid {
			m.PowerVoltageNominalV = &power.Float64
		}
		if under.Valid {
			v := under.Int64 != 0
			m.UnderVoltageNow = &v
		}
		result = append(result, m)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate metrics: %w", err)
	}
	return result, nil
}
