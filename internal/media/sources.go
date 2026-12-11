package media

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	"pinet/internal/telemetry"
)

// MaxResponseBytes bounds what one management read may pull in. A busy gateway
// must not be able to make the experiment process allocate without limit.
const MaxResponseBytes = 4 << 20

// DNSAnswerIP mirrors one serialized DNS answer.
type DNSAnswerIP struct {
	IP  string `json:"ip"`
	TTL uint32 `json:"ttl"`
}

// DNSQuery mirrors the read-only DNS inventory published by the gateway API.
// The experiment process runs no DNS capture of its own and changes nothing the
// gateway serves.
type DNSQuery struct {
	Timestamp         time.Time     `json:"timestamp"`
	ClientMAC         string        `json:"client_mac"`
	ClientIP          string        `json:"client_ip"`
	ResolverIP        string        `json:"resolver_ip"`
	Domain            string        `json:"domain"`
	Type              string        `json:"type"`
	ID                uint16        `json:"id"`
	ClientPort        uint16        `json:"client_port"`
	ResponseTimestamp *time.Time    `json:"response_timestamp,omitempty"`
	ResponseCode      *string       `json:"response_code,omitempty"`
	AnswerCount       *int          `json:"answer_count,omitempty"`
	ResolvedIPs       []DNSAnswerIP `json:"resolved_ips,omitempty"`
}

// SourceStatus reports one evidence source honestly. A source that could not be
// read is never presented as a source that saw nothing.
type SourceStatus struct {
	Name          string    `json:"name"`
	BaseURL       string    `json:"base_url,omitempty"`
	Configured    bool      `json:"configured"`
	Available     bool      `json:"available"`
	LastAttemptAt time.Time `json:"last_attempt_at,omitempty"`
	LastOKAt      time.Time `json:"last_ok_at,omitempty"`
	LastError     string    `json:"last_error,omitempty"`
	Fetched       int64     `json:"fetched_records"`
	Usable        int64     `json:"usable_records"`
	Truncated     bool      `json:"truncated,omitempty"`
}

type readClient struct {
	base   string
	client *http.Client
}

func newReadClient(name, base string) (*readClient, error) {
	if base == "" {
		return nil, nil
	}
	u, err := url.Parse(base)
	if err != nil {
		return nil, fmt.Errorf("%s source URL: %w", name, err)
	}
	if u.Scheme != "http" {
		return nil, fmt.Errorf("%s source must be plain http on loopback, got %q", name, u.Scheme)
	}
	host := u.Hostname()
	if host == "" {
		return nil, fmt.Errorf("%s source URL has no host", name)
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		ips, lookup := net.LookupHost(host)
		if lookup != nil || len(ips) != 1 {
			return nil, fmt.Errorf("%s source host %q must resolve to a single loopback address", name, host)
		}
		addr, err = netip.ParseAddr(ips[0])
		if err != nil {
			return nil, fmt.Errorf("%s source host %q is not an IP literal", name, host)
		}
	}
	// Evidence comes from read-only loopback services on the same machine. A LAN
	// address would mean pulling gateway data over an unauthenticated network.
	if !addr.IsLoopback() {
		return nil, fmt.Errorf("%s source %q must be loopback", name, base)
	}
	return &readClient{base: strings.TrimRight(u.String(), "/"), client: &http.Client{Timeout: 4 * time.Second}}, nil
}

func (c *readClient) getJSON(ctx context.Context, path string, query url.Values, out any) error {
	endpoint := c.base + path
	if len(query) > 0 {
		endpoint += "?" + query.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return err
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("source %s returned HTTP %d", path, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxResponseBytes))
	if err != nil {
		return err
	}
	if err := json.Unmarshal(body, out); err != nil {
		return fmt.Errorf("decode %s: %w", path, err)
	}
	return nil
}

// Correlator refreshes DNS and TLS evidence into an Attributor on a schedule.
// It owns no capture of its own: it reads the gateway's and the TLS audit
// service's existing loopback APIs.
type Correlator struct {
	dns  *readClient
	tls  *readClient
	mu   sync.Mutex
	stat map[string]*SourceStatus
	last time.Time
	now  func() time.Time
}

// NewCorrelator accepts empty base URLs to disable a source; a disabled source
// still appears in the status report so a report cannot claim full attribution.
func NewCorrelator(dnsBase, tlsBase string) (*Correlator, error) {
	c := &Correlator{stat: map[string]*SourceStatus{}, now: time.Now}
	dns, err := newReadClient("dns", dnsBase)
	if err != nil {
		return nil, err
	}
	tls, err := newReadClient("tls", tlsBase)
	if err != nil {
		return nil, err
	}
	c.dns, c.tls = dns, tls
	c.stat["dns"] = &SourceStatus{Name: "dns", BaseURL: dnsBase, Configured: dns != nil, Available: false}
	c.stat["tls"] = &SourceStatus{Name: "tls", BaseURL: tlsBase, Configured: tls != nil, Available: false}
	return c, nil
}

// Enabled reports whether at least one evidence source can be read.
func (c *Correlator) Enabled() bool { return c.dns != nil || c.tls != nil }

// Run refreshes evidence until the context ends. The first pass is immediate so
// an experiment does not start with an empty model for no reason.
func (c *Correlator) Run(ctx context.Context, interval time.Duration, a *Attributor) {
	if interval < time.Second {
		interval = time.Second
	}
	c.refresh(a)
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			c.refresh(a)
		}
	}
}

func (c *Correlator) refresh(a *Attributor) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	if c.dns != nil {
		c.refreshDNS(ctx, a)
	}
	if c.tls != nil {
		c.refreshTLS(ctx, a)
	}
}

func (c *Correlator) mark(name string, fn func() (fetched, usable int, truncated bool, err error)) {
	c.mu.Lock()
	st := c.stat[name]
	st.LastAttemptAt = c.now().UTC()
	c.mu.Unlock()
	fetched, usable, truncated, err := fn()
	c.mu.Lock()
	defer c.mu.Unlock()
	if err != nil {
		st.Available = false
		st.LastError = err.Error()
		return
	}
	st.Available = true
	st.LastOKAt = c.now().UTC()
	st.LastError = ""
	st.Fetched += int64(fetched)
	st.Usable += int64(usable)
	if truncated {
		st.Truncated = true
	}
}

func (c *Correlator) refreshDNS(ctx context.Context, a *Attributor) {
	c.mark("dns", func() (int, int, bool, error) {
		var queries []DNSQuery
		if err := c.dns.getJSON(ctx, "/api/dns/queries", nil, &queries); err != nil {
			return 0, 0, false, err
		}
		truncated := false
		if len(queries) > 4096 {
			queries = queries[len(queries)-4096:]
			truncated = true
		}
		seen, records := FeedDNS(a, queries)
		return seen, records, truncated, nil
	})
}

func (c *Correlator) refreshTLS(ctx context.Context, a *Attributor) {
	c.mark("tls", func() (int, int, bool, error) {
		c.mu.Lock()
		since := c.last
		c.mu.Unlock()
		var body struct {
			Flows []telemetry.TLSFlowEvent `json:"flows"`
			Total int                      `json:"total"`
		}
		q := url.Values{"page_size": {"500"}, "page": {"1"}}
		if err := c.tls.getJSON(ctx, "/api/tls/flows", q, &body); err != nil {
			return 0, 0, false, err
		}
		fresh := make([]telemetry.TLSFlowEvent, 0, len(body.Flows))
		for _, f := range body.Flows {
			if since.IsZero() || f.Timestamp.After(since) {
				fresh = append(fresh, f)
			}
		}
		visible, outer := FeedTLS(a, fresh)
		if len(body.Flows) > 0 {
			latest := body.Flows[0].Timestamp
			for _, f := range body.Flows {
				if f.Timestamp.After(latest) {
					latest = f.Timestamp
				}
			}
			c.mu.Lock()
			c.last = latest
			c.mu.Unlock()
		}
		return len(fresh), visible + outer, body.Total > len(body.Flows), nil
	})
}

// Snapshot returns the source status plus the attributor's own counts.
func (c *Correlator) Snapshot() []SourceStatus {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]SourceStatus, 0, len(c.stat))
	for _, name := range []string{"dns", "tls"} {
		if st, ok := c.stat[name]; ok {
			out = append(out, *st)
		}
	}
	return out
}

// FeedDNS applies DNS observations and reports how many queries carried a
// usable answer, so "no DNS seen" and "DNS seen without answers" stay distinct.
func FeedDNS(a *Attributor, queries []DNSQuery) (queriesSeen, answerRecords int) {
	for _, q := range queries {
		if q.Domain == "" {
			continue
		}
		queriesSeen++
		at := q.Timestamp
		if q.ResponseTimestamp != nil && !q.ResponseTimestamp.IsZero() {
			at = *q.ResponseTimestamp
		}
		a.AddDNSQuery(q.ClientIP, q.Domain, at)
		for _, ip := range q.ResolvedIPs {
			if ip.IP == "" {
				continue
			}
			a.AddDNSAnswer(q.ClientIP, q.Domain, ip.IP, time.Duration(ip.TTL)*time.Second, at)
			answerRecords++
		}
	}
	return queriesSeen, answerRecords
}

// FeedTLS applies ClientHello observations. An ECH outer name, or any name from
// a parse status that is not an explicit SNI match, is recorded as an inference
// rather than as the service name.
func FeedTLS(a *Attributor, flows []telemetry.TLSFlowEvent) (visible, inferenceOnly int) {
	for _, f := range flows {
		if f.SNI == "" {
			continue
		}
		switch f.ParseStatus {
		case "sni_visible":
			a.AddTLSSNI(f.ClientIP, f.DestinationIP, f.SNI, false, f.Timestamp)
			visible++
		case "ech_offered_outer_sni_only":
			a.AddTLSSNI(f.ClientIP, f.DestinationIP, f.SNI, true, f.Timestamp)
			inferenceOnly++
		default:
			a.AddTLSSNI(f.ClientIP, f.DestinationIP, f.SNI, true, f.Timestamp)
			inferenceOnly++
		}
	}
	return visible, inferenceOnly
}
