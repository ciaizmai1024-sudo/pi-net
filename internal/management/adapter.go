// Package management provides bounded, read-only adapters to existing local
// services. Loopback network restrictions are not user authentication.
package management

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
)

const maxBody = 1 << 20

var errOffline = errors.New("service offline")

// State distinguishes an unconfigured adapter from an unreachable data source.
type State struct {
	Name         string     `json:"name"`
	Status       string     `json:"status"`
	Enabled      bool       `json:"enabled"`
	Available    bool       `json:"available"`
	UpdatedAt    *time.Time `json:"updated_at"`
	Error        string     `json:"error,omitempty"`
	Capabilities []string   `json:"capabilities"`
}
type Adapter interface {
	Name() string
	State(context.Context) State
	Read(context.Context, string) (json.RawMessage, error)
}
type endpoint struct {
	name, base, probe string
	paths             map[string]string
	client            *http.Client
}

func (e *endpoint) Name() string { return e.name }
func (e *endpoint) Read(ctx context.Context, resource string) (json.RawMessage, error) {
	path, ok := e.paths[resource]
	if !ok {
		return nil, errors.New("unsupported capability")
	}
	if e.base == "" {
		return nil, errors.New("not configured")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, e.base+path, nil)
	if err != nil {
		return nil, err
	}
	resp, err := e.client.Do(req)
	if err != nil {
		return nil, errOffline
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, errors.New("source returned non-success")
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil || len(raw) > maxBody || !json.Valid(raw) {
		return nil, errors.New("invalid or oversized source response")
	}
	return json.RawMessage(raw), nil
}
func (e *endpoint) State(ctx context.Context) State {
	caps := make([]string, 0, len(e.paths))
	for k := range e.paths {
		caps = append(caps, k)
	}
	sort.Strings(caps)
	s := State{Name: e.name, Status: "not_configured", Capabilities: caps}
	if e.base == "" {
		return s
	}
	s.Enabled = true
	if _, err := e.Read(ctx, e.probe); err != nil {
		s.Status = "data_unavailable"
		s.Error = "source data unavailable"
		if errors.Is(err, errOffline) {
			s.Status = "service_offline"
			s.Error = "local service unreachable"
		}
		return s
	}
	now := time.Now().UTC()
	s.Status = "available"
	s.Available = true
	s.UpdatedAt = &now
	return s
}

// NewLocalAdapter allows only literal loopback addresses; it never follows
// redirects or proxies. The resource map is static and cannot be user supplied
// through HTTP, preventing access to arbitrary local endpoints.
func NewLocalAdapter(name, base, probe string, paths map[string]string) (Adapter, error) {
	if name == "" || len(paths) == 0 || paths[probe] == "" {
		return nil, errors.New("invalid adapter")
	}
	copyPaths := make(map[string]string, len(paths))
	for k, p := range paths {
		if k == "" || !strings.HasPrefix(p, "/api/") || strings.ContainsAny(p, "?#") || strings.Contains(p, "..") {
			return nil, errors.New("invalid capability")
		}
		copyPaths[k] = p
	}
	if base != "" {
		u, err := url.Parse(base)
		if err != nil || u.Scheme != "http" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
			return nil, errors.New("adapter must use literal loopback HTTP origin")
		}
		ip, err := netip.ParseAddr(u.Hostname())
		if err != nil || !ip.IsLoopback() || u.Port() == "" {
			return nil, errors.New("adapter must use literal loopback address and explicit port")
		}
		base = strings.TrimRight(u.String(), "/")
	}
	transport := &http.Transport{Proxy: nil, DialContext: (&net.Dialer{Timeout: time.Second}).DialContext, MaxIdleConnsPerHost: 2, IdleConnTimeout: 30 * time.Second, DisableCompression: true}
	client := &http.Client{Transport: transport, Timeout: 2 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return &endpoint{name: name, base: base, probe: probe, paths: copyPaths, client: client}, nil
}

// States probes adapters concurrently so one failed service does not suppress
// the others; each request has a bounded deadline.
func States(ctx context.Context, adapters []Adapter) []State {
	out := make([]State, len(adapters))
	var wg sync.WaitGroup
	for i, a := range adapters {
		wg.Add(1)
		go func(i int, a Adapter) { defer wg.Done(); out[i] = a.State(ctx) }(i, a)
	}
	wg.Wait()
	return out
}
