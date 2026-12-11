// Package sqlite provides a pure-Go local settings store.
package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"

	"pinet/internal/storage"

	_ "modernc.org/sqlite"
)

const schemaVersion = 4

type Store struct{ db *sql.DB }

var _ storage.Settings = (*Store)(nil)

// Open opens a file-backed database. Its parent directory must already exist
// and be private. New files are created with owner-only permissions.
// Do not use this store for secrets; SQLite journal files are also sensitive.
func Open(ctx context.Context, path string) (*Store, error) {
	if path == "" || path == ":memory:" {
		return nil, errors.New("sqlite: an explicit file path is required")
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("sqlite path: %w", err)
	}
	f, err := os.OpenFile(abs, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err == nil {
		if err = f.Close(); err != nil {
			return nil, fmt.Errorf("sqlite create: %w", err)
		}
	} else if !errors.Is(err, os.ErrExist) {
		return nil, fmt.Errorf("sqlite create: %w", err)
	}
	// Encode the filename to prevent SQLite URI parameters in a user-supplied path.
	u := &url.URL{Scheme: "file", Path: abs}
	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		return nil, fmt.Errorf("sqlite open: %w", err)
	}
	// Keep migrations and writes serialized within this process.
	db.SetMaxOpenConns(1)
	s := &Store{db: db}
	if err = s.migrate(ctx); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) migrate(ctx context.Context) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin migration: %w", err)
	}
	defer tx.Rollback()
	var version int
	if err = tx.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
		return fmt.Errorf("read schema version: %w", err)
	}
	if version > schemaVersion {
		return fmt.Errorf("sqlite schema version %d is newer than supported %d", version, schemaVersion)
	}
	if version < 1 {
		if _, err = tx.ExecContext(ctx, `CREATE TABLE settings (key TEXT PRIMARY KEY NOT NULL, value TEXT NOT NULL)`); err != nil {
			return fmt.Errorf("migration 1: %w", err)
		}
		if _, err = tx.ExecContext(ctx, `PRAGMA user_version = 1`); err != nil {
			return fmt.Errorf("set schema version 1: %w", err)
		}
		version = 1
	}
	if version < 2 {
		if _, err = tx.ExecContext(ctx, `CREATE TABLE metric_samples (
			sampled_at INTEGER PRIMARY KEY NOT NULL,
			cpu_usage REAL,
			memory_total INTEGER NOT NULL,
			memory_available INTEGER NOT NULL,
			disk_total INTEGER NOT NULL,
			disk_available INTEGER NOT NULL,
			cpu_temperature REAL,
			core_voltage REAL,
			power_voltage_nominal REAL,
			under_voltage INTEGER
		)`); err != nil {
			return fmt.Errorf("migration 2: %w", err)
		}
		if _, err = tx.ExecContext(ctx, `CREATE INDEX metric_samples_sampled_at ON metric_samples(sampled_at)`); err != nil {
			return fmt.Errorf("migration 2 index: %w", err)
		}
		if _, err = tx.ExecContext(ctx, `PRAGMA user_version = 2`); err != nil {
			return fmt.Errorf("set schema version 2: %w", err)
		}
	}
	if version < 3 {
		_, err = tx.ExecContext(ctx, `CREATE TABLE tls_events (id TEXT PRIMARY KEY NOT NULL, observed_at INTEGER NOT NULL, client_ip TEXT NOT NULL, client_mac TEXT NOT NULL, destination_ip TEXT NOT NULL, sni TEXT NOT NULL, payload TEXT NOT NULL)`)
		if err != nil {
			return fmt.Errorf("migration 3: %w", err)
		}
		for _, q := range []string{`CREATE INDEX tls_events_time ON tls_events(observed_at)`, `CREATE INDEX tls_events_client ON tls_events(client_ip, observed_at)`, `CREATE INDEX tls_events_sni ON tls_events(sni, observed_at)`} {
			if _, err = tx.ExecContext(ctx, q); err != nil {
				return fmt.Errorf("migration 3 index: %w", err)
			}
		}
		if _, err = tx.ExecContext(ctx, `PRAGMA user_version = 3`); err != nil {
			return fmt.Errorf("set schema version 3: %w", err)
		}
	}
	if version < 4 {
		for _, q := range []string{
			`CREATE TABLE IF NOT EXISTS http_events (id TEXT PRIMARY KEY NOT NULL, observed_at INTEGER NOT NULL, client_ip TEXT NOT NULL, host TEXT NOT NULL, method TEXT NOT NULL, status INTEGER, path_class TEXT NOT NULL, has_range INTEGER NOT NULL, payload TEXT NOT NULL)`,
			`CREATE INDEX IF NOT EXISTS http_events_time ON http_events(observed_at)`,
			`CREATE INDEX IF NOT EXISTS http_events_host ON http_events(host, observed_at)`,
			`CREATE INDEX IF NOT EXISTS http_events_client ON http_events(client_ip, observed_at)`,
			`PRAGMA user_version = 4`,
		} {
			if _, err = tx.ExecContext(ctx, q); err != nil {
				return fmt.Errorf("migration 4: %w", err)
			}
		}
	}
	if err = tx.Commit(); err != nil {
		return fmt.Errorf("commit migration: %w", err)
	}
	return nil
}

func (s *Store) Get(ctx context.Context, key string) (string, bool, error) {
	var value string
	err := s.db.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = ?`, key).Scan(&value)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("get setting: %w", err)
	}
	return value, true, nil
}
func (s *Store) Put(ctx context.Context, key, value string) error {
	if key == "" {
		return errors.New("empty setting key")
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, key, value)
	if err != nil {
		return fmt.Errorf("put setting: %w", err)
	}
	return nil
}
func (s *Store) Delete(ctx context.Context, key string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM settings WHERE key = ?`, key)
	if err != nil {
		return fmt.Errorf("delete setting: %w", err)
	}
	return nil
}
func (s *Store) Close() error { return s.db.Close() }
