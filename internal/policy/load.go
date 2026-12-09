package policy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
)

const MaxPolicyFileBytes = 1 << 20

// Load reads a local, private JSON policy file. It validates intent only and
// never applies hostapd, firewall, routing, or DNS changes.
func Load(path string) (*Evaluator, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open policy file: %w", err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat policy file: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("policy path must be a regular file")
	}
	if info.Size() > MaxPolicyFileBytes {
		return nil, fmt.Errorf("policy file exceeds %d bytes", MaxPolicyFileBytes)
	}
	if info.Mode().Perm()&0077 != 0 {
		return nil, fmt.Errorf("policy file permissions must not grant group or other access")
	}
	decoder := json.NewDecoder(io.LimitReader(f, MaxPolicyFileBytes+1))
	var raw json.RawMessage
	if err := decoder.Decode(&raw); err != nil {
		return nil, fmt.Errorf("decode policy file: %w", err)
	}
	if len(raw) == 0 || raw[0] != '{' {
		return nil, fmt.Errorf("policy file must contain a JSON object")
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		return nil, fmt.Errorf("policy file must contain exactly one JSON object")
	}
	strict := json.NewDecoder(bytes.NewReader(raw))
	strict.DisallowUnknownFields()
	var p Policy
	if err := strict.Decode(&p); err != nil {
		return nil, fmt.Errorf("decode policy file: %w", err)
	}
	return NewEvaluator(p)
}
