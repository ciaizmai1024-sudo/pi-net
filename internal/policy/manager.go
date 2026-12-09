package policy

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
)

type Manager struct {
	mu      sync.RWMutex
	path    string
	current *Evaluator
}

func OpenManager(path string) (*Manager, error) {
	e, err := Load(path)
	if err != nil {
		return nil, err
	}
	return &Manager{path: path, current: e}, nil
}
func NewMemoryManager(p Policy) (*Manager, error) {
	e, err := NewEvaluator(p)
	if err != nil {
		return nil, err
	}
	return &Manager{current: e}, nil
}
func (m *Manager) Snapshot() *Evaluator { m.mu.RLock(); defer m.mu.RUnlock(); return m.current }
func (m *Manager) Update(p Policy) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	next, err := NewEvaluator(p)
	if err != nil {
		return err
	}
	if m.path != "" {
		if err := persist(m.path, next.Policy()); err != nil {
			return fmt.Errorf("persist AP policy: %w", err)
		}
	}
	m.current = next
	return nil
}
func persist(path string, p Policy) error {
	data, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".pinet-policy-*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if err := f.Chmod(0600); err != nil {
		f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	if directory, err := os.Open(dir); err == nil {
		_ = directory.Sync()
		_ = directory.Close()
	}
	return nil
}
