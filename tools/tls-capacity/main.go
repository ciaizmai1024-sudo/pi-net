// tls-capacity generates synthetic metadata in an isolated temporary database.
// It must not be run against production databases; no capture traffic is used.
package main

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"time"

	_ "modernc.org/sqlite"
	"pinet/adapters/sqlite"
	"pinet/internal/telemetry"
)

func size(path string) int64 {
	st, e := os.Stat(path)
	if e != nil {
		return 0
	}
	return st.Size()
}
func main() {
	ctx := context.Background()
	dir, err := os.MkdirTemp("", "pinet-capacity-")
	if err != nil {
		panic(err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "bench.db")
	s, err := sqlite.Open(ctx, path)
	if err != nil {
		panic(err)
	}
	defer s.Close()
	inspect, err := sql.Open("sqlite", path)
	if err != nil {
		panic(err)
	}
	defer inspect.Close()
	now := time.Now().UTC()
	batch := make([]telemetry.TLSFlowEvent, 0, 100)
	started := time.Now()
	for n := 1; n <= 100000; n++ {
		batch = append(batch, telemetry.TLSFlowEvent{ID: fmt.Sprintf("%032x", n), Timestamp: now.Add(time.Duration(n) * time.Millisecond), ClientIP: "192.0.2.1", ClientMAC: "02:00:00:00:00:01", DestinationIP: "198.51.100.2", SourcePort: uint16(1024 + n%60000), DestinationPort: 443, Interface: "veth0", Transport: "TCP", SNI: fmt.Sprintf("service-%d.example.test", n%100), ALPNOffered: []string{"h2", "http/1.1"}, LegacyVersion: 771, PacketsObserved: 3, BytesObserved: 1500, ParseStatus: "sni_visible", ObservationSource: "passive_tcp_payload_prefix"})
		if len(batch) == cap(batch) {
			if err = s.InsertTLSBatch(ctx, batch, now.Add(-7*24*time.Hour)); err != nil {
				panic(err)
			}
			batch = batch[:0]
		}
		if n == 1000 || n == 10000 || n == 100000 {
			t := time.Now()
			rows, total, e := s.TLSFlowsPage(ctx, sqlite.TLSQuery{ClientIP: "192.0.2.1", Limit: 50})
			if e != nil {
				panic(e)
			}
			fmt.Printf("n=%d db_bytes=%d wal_bytes=%d mean_db_bytes=%.2f page_rows=%d total=%d query_ms=%.3f elapsed_s=%.2f\n", n, size(path), size(path+"-wal"), float64(size(path))/float64(n), len(rows), total, float64(time.Since(t).Microseconds())/1000, time.Since(started).Seconds())
		}
	}
	var indexBytes int64
	e := inspect.QueryRow(`SELECT coalesce(sum(pgsize),0) FROM dbstat WHERE name LIKE 'tls_events_%' OR name = 'sqlite_autoindex_tls_events_1'`).Scan(&indexBytes)
	if e != nil {
		fmt.Printf("index_bytes=unavailable reason=%q\n", e.Error())
	} else {
		fmt.Printf("index_bytes=%d\n", indexBytes)
	}
	t := time.Now()
	if err = s.PruneTLS(ctx, now.Add(200*time.Second)); err != nil {
		panic(err)
	}
	var free, pageSize int64
	inspect.QueryRow(`PRAGMA freelist_count`).Scan(&free)
	inspect.QueryRow(`PRAGMA page_size`).Scan(&pageSize)
	fmt.Printf("prune_ms=%.3f post_prune_db_bytes=%d reusable_free_pages=%d reusable_free_bytes=%d wal_bytes=%d\n", float64(time.Since(t).Microseconds())/1000, size(path), free, free*pageSize, size(path+"-wal"))
}
