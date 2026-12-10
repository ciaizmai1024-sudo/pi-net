package sqlite

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"pinet/internal/storage"
)

func TestMetricPersistenceAndRange(t *testing.T) {
	s, err := Open(context.Background(), filepath.Join(t.TempDir(), "metrics.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	cpu, temp, voltage, under := 42.5, 51.2, 1.25, false
	stamp := time.Now().UTC().Truncate(time.Millisecond)
	sample := storage.MetricSample{Timestamp: stamp, CPUUsagePercent: &cpu, MemoryTotalBytes: 1000, MemoryAvailableBytes: 400, DiskTotalBytes: 2000, DiskAvailableBytes: 800, CPUTemperatureC: &temp, CoreVoltageV: &voltage, UnderVoltageNow: &under}
	if err := s.InsertMetric(context.Background(), sample); err != nil {
		t.Fatal(err)
	}
	got, err := s.MetricsSince(context.Background(), stamp.Add(-time.Second), 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].CPUUsagePercent == nil || *got[0].CPUUsagePercent != cpu || got[0].MemoryAvailableBytes != 400 || got[0].CPUTemperatureC == nil || *got[0].CPUTemperatureC != temp || got[0].UnderVoltageNow == nil || *got[0].UnderVoltageNow {
		t.Fatalf("%+v", got)
	}
	got, err = s.MetricsSince(context.Background(), stamp.Add(time.Second), 10)
	if err != nil || len(got) != 0 {
		t.Fatalf("%+v %v", got, err)
	}
}
func TestMigratesExistingSettingsSchema(t *testing.T) {
	path := filepath.Join(t.TempDir(), "v1.db")
	s, err := Open(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Put(context.Background(), "existing", "kept"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`DROP TABLE metric_samples; DROP TABLE tls_events; PRAGMA user_version=1`); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	value, ok, err := s.Get(context.Background(), "existing")
	if err != nil || !ok || value != "kept" {
		t.Fatalf("%q %v %v", value, ok, err)
	}
	var version int
	if err := s.db.QueryRow("PRAGMA user_version").Scan(&version); err != nil || version != schemaVersion {
		t.Fatalf("version=%d err=%v", version, err)
	}
}
