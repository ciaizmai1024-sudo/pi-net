package config

import (
	"errors"
	"fmt"
	"os"
)

// LoadHTTPAuditKey reads the local HMAC secret for HTTP audit fingerprints.
// The key must never be hard-coded or logged; only the path is safe to report.
// A missing file is a hard configuration error: callers must not substitute a
// default key, because that would make identical-looking digests comparable
// across installations.
func LoadHTTPAuditKey(path string) ([]byte, error) {
	if path == "" {
		return nil, errors.New("HTTP audit HMAC key file is required")
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("HTTP audit HMAC key: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("HTTP audit HMAC key must be a regular file")
	}
	if info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("HTTP audit HMAC key permissions must be 0700 or stricter, got %04o", info.Mode().Perm())
	}
	if info.Size() < 32 || info.Size() > 512 {
		return nil, errors.New("HTTP audit HMAC key must be 32-512 bytes")
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("HTTP audit HMAC key: %w", err)
	}
	if len(b) > 0 && b[len(b)-1] == '\n' {
		b = b[:len(b)-1]
	}
	if len(b) < 32 {
		return nil, errors.New("HTTP audit HMAC key must be at least 32 bytes")
	}
	return b, nil
}
