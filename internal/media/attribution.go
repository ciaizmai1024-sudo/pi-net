package media

import (
	"net"
	"sort"
	"strings"
	"sync"
	"time"
)

// Proof kinds, ordered from directly observed application data down to a
// time-windowed DNS inference. Reports must carry the kind so a reader can see
// how a domain was attached to a flow, and never sees a bare "likely".
const (
	ProofHTTPHost  = "http_host_header"
	ProofTLSSNI    = "tls_clienthello_sni"
	ProofTLSOuter  = "tls_outer_sni_only"
	ProofDNSAnswer = "dns_answer_ttl_window"
	ProofDNSQuery  = "dns_query_observed"
	ProofUnknown   = "unknown"
	UnknownDomain  = "unknown"
	maxDNSWindow   = 30 * time.Minute
	maxEvidenceAge = 2 * time.Hour
)

// Evidence is one reason to attach a name to a flow. Observed is true only when
// the name itself was seen on the wire for that flow (HTTP Host, ClientHello
// SNI). Anything derived from a DNS answer within its TTL is an inference.
type Evidence struct {
	Domain string `json:"domain"`
	Proof  string `json:"proof"`
	// Bound is true when the observation actually involved this server address.
	// A bare DNS query involves only the client, so it can never name the traffic
	// to a particular server: it is reported as context and excluded from the
	// traffic ledger.
	Bound      bool      `json:"bound_to_flow"`
	Observed   bool      `json:"observed"`
	Inferred   bool      `json:"inferred"`
	ServerIP   string    `json:"server_ip"`
	ClientIP   string    `json:"client_ip"`
	At         time.Time `json:"at"`
	TTLSeconds int       `json:"ttl_seconds,omitempty"`
	Expires    time.Time `json:"expires_at,omitempty"`
	Caveat     string    `json:"caveat,omitempty"`
	SharedIP   bool      `json:"shared_ip,omitempty"`
}

// Attribution is the resolved name set for one client-server pair at a time.
type Attribution struct {
	ClientIP string     `json:"client_ip"`
	ServerIP string     `json:"server_ip"`
	At       time.Time  `json:"at"`
	Evidence []Evidence `json:"evidence"`
	Untitled bool       `json:"untitled"`
	SharedIP bool       `json:"shared_ip"`
	Basis    string     `json:"basis"`
	Caveats  []string   `json:"caveats,omitempty"`
}

type dnsAnswer struct {
	clientIP, domain, ip string
	seen                 time.Time
	expires              time.Time
	ttl                  time.Duration
	cname                bool
}

type nameRecord struct {
	clientIP, serverIP, name string
	at                       time.Time
	outerOnly                bool
}

// Attributor keeps bounded, time-windowed DNS answers plus observed TLS and
// HTTP names. It is deliberately independent of any capture mechanism: the
// caller feeds it observations and asks what a flow can be called.
type Attributor struct {
	mu         sync.Mutex
	answers    []dnsAnswer
	sni        []nameRecord
	hosts      []nameRecord
	queries    []nameRecord
	maxAnswers int
	maxNames   int
	now        func() time.Time
}

func NewAttributor() *Attributor {
	return &Attributor{maxAnswers: 2048, maxNames: 1024, now: time.Now}
}

// AddDNSAnswer records one address the client was told to use, with the TTL the
// server actually served. A zero TTL is stored but never usable, and the window
// is capped so an absurd TTL cannot make an old answer immortal.
func (a *Attributor) AddDNSAnswer(clientIP, domain, ip string, ttl time.Duration, at time.Time) {
	if domain == "" || ip == "" {
		return
	}
	if ttl > maxDNSWindow {
		ttl = maxDNSWindow
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.answers = append(a.answers, dnsAnswer{clientIP: clientIP, domain: strings.ToLower(domain), ip: ip,
		seen: at, expires: at.Add(ttl), ttl: ttl})
	if len(a.answers) > a.maxAnswers {
		a.answers = a.answers[len(a.answers)-a.maxAnswers:]
	}
}

// AddDNSQuery records that the client asked for a name. Without an observed
// answer this is only weak evidence: the client may never have used the name.
func (a *Attributor) AddDNSQuery(clientIP, domain string, at time.Time) {
	if domain == "" {
		return
	}
	a.push(&a.queries, nameRecord{clientIP: clientIP, name: strings.ToLower(domain), at: at})
}

// AddTLSSNI records a ClientHello server name. outerOnly marks an ECH case
// where only the outer authentication name is visible, which must not be
// presented as the real service name.
func (a *Attributor) AddTLSSNI(clientIP, serverIP, sni string, outerOnly bool, at time.Time) {
	if sni == "" {
		return
	}
	a.push(&a.sni, nameRecord{clientIP: clientIP, serverIP: serverIP, name: strings.ToLower(sni), at: at, outerOnly: outerOnly})
}

// AddHTTPHost records a Host header, the strongest available application name.
func (a *Attributor) AddHTTPHost(clientIP, serverIP, host string, at time.Time) {
	if host == "" {
		return
	}
	// A Host header may carry a port. SplitHostPort is used rather than cutting
	// at the last colon so an IPv6 literal is not mangled.
	name := host
	if h, _, err := net.SplitHostPort(host); err == nil {
		name = h
	} else if strings.Count(host, ":") > 1 {
		name = host // a bare IPv6 literal, not a host:port pair
	} else if i := strings.LastIndexByte(name, ':'); i > 0 && strings.LastIndexByte(name, '.') > i {
		name = name[:i]
	}
	a.push(&a.hosts, nameRecord{clientIP: clientIP, serverIP: serverIP, name: strings.ToLower(name), at: at})
}

func (a *Attributor) push(dst *[]nameRecord, rec nameRecord) {
	*dst = append(*dst, rec)
	if len(*dst) > a.maxNames {
		*dst = (*dst)[len(*dst)-a.maxNames:]
	}
}

// Attribute resolves the names usable for clientIP talking to serverIP at time
// at. Nothing is guessed when no evidence survives: the caller is told the flow
// is untitled so a report can print unknown instead of inventing a name.
func (a *Attributor) Attribute(clientIP, serverIP string, at time.Time) Attribution {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := Attribution{ClientIP: clientIP, ServerIP: serverIP, At: at.UTC()}
	seen := map[string]Evidence{}
	add := func(e Evidence) {
		if e.Domain == "" {
			return
		}
		if prev, ok := seen[e.Domain]; ok && proofRank(prev.Proof) >= proofRank(e.Proof) {
			return
		}
		seen[e.Domain] = e
	}
	for _, rec := range a.hosts {
		if rec.name == "" || (rec.clientIP != "" && clientIP != "" && rec.clientIP != clientIP) || rec.serverIP != serverIP {
			continue
		}
		if at.Sub(rec.at) > maxEvidenceAge || rec.at.After(at.Add(time.Minute)) {
			continue
		}
		add(Evidence{Domain: rec.name, Proof: ProofHTTPHost, Bound: true, Observed: true, ServerIP: serverIP, ClientIP: clientIP, At: rec.at.UTC()})
	}
	for _, rec := range a.sni {
		if (rec.clientIP != "" && clientIP != "" && rec.clientIP != clientIP) || rec.serverIP != serverIP {
			continue
		}
		if at.Sub(rec.at) > maxEvidenceAge || rec.at.After(at.Add(time.Minute)) {
			continue
		}
		if rec.outerOnly {
			add(Evidence{Domain: rec.name, Proof: ProofTLSOuter, Bound: true, Observed: true, Inferred: true,
				ServerIP: serverIP, ClientIP: clientIP, At: rec.at.UTC(),
				Caveat: "ECH inner name not visible; this is the outer authentication name only"})
			continue
		}
		add(Evidence{Domain: rec.name, Proof: ProofTLSSNI, Bound: true, Observed: true, ServerIP: serverIP, ClientIP: clientIP,
			At: rec.at.UTC(), Caveat: "ClientHello name only; encrypted content was not decrypted"})
	}
	domains := map[string]bool{}
	for _, ans := range a.answers {
		if ans.ip != serverIP || (ans.clientIP != "" && clientIP != "" && ans.clientIP != clientIP) {
			continue
		}
		// The answer must exist before the flow observation and still be inside
		// the TTL the server served; an expired answer is not evidence.
		if ans.seen.After(at) || at.After(ans.expires) {
			continue
		}
		domains[ans.domain] = true
		add(Evidence{Domain: ans.domain, Proof: ProofDNSAnswer, Bound: true, Inferred: true, ServerIP: serverIP, ClientIP: clientIP,
			At: ans.seen.UTC(), TTLSeconds: int(ans.ttl / time.Second), Expires: ans.expires.UTC()})
	}
	if len(domains) > 1 {
		// A shared CDN address answers "which domains resolve here", not "this
		// flow belongs to this one domain". Only the DNS inferences are diluted;
		// names seen on the wire for this flow keep their strength.
		for k, v := range seen {
			if v.Proof != ProofDNSAnswer {
				continue
			}
			v.SharedIP = true
			if v.Caveat == "" {
				v.Caveat = "shared address resolved for multiple names"
			} else {
				v.Caveat += "; shared address resolved for multiple names"
			}
			seen[k] = v
		}
		out.SharedIP = true
	}
	for _, rec := range a.queries {
		if rec.clientIP != "" && clientIP != "" && rec.clientIP != clientIP {
			continue
		}
		if at.Sub(rec.at) > maxEvidenceAge || rec.at.After(at) {
			continue
		}
		if _, ok := seen[rec.name]; ok {
			continue
		}
		// A query with no observed answer is kept only when nothing else exists,
		// and it is never reported as observed use of the name.
		add(Evidence{Domain: rec.name, Proof: ProofDNSQuery, Inferred: true, ClientIP: clientIP, ServerIP: serverIP, At: rec.at.UTC(),
			Caveat: "query observed, no answer observed for this address"})
	}
	for _, e := range seen {
		out.Evidence = append(out.Evidence, e)
	}
	sort.Slice(out.Evidence, func(i, j int) bool {
		if proofRank(out.Evidence[i].Proof) != proofRank(out.Evidence[j].Proof) {
			return proofRank(out.Evidence[i].Proof) > proofRank(out.Evidence[j].Proof)
		}
		return out.Evidence[i].Domain < out.Evidence[j].Domain
	})
	if len(out.Evidence) == 0 {
		out.Untitled = true
		out.Basis = ProofUnknown
		return out
	}
	out.Basis = out.Evidence[0].Proof
	caveats := []string(nil)
	for _, e := range out.Evidence {
		if e.Caveat != "" {
			caveats = append(caveats, e.Domain+": "+e.Caveat)
		}
	}
	out.Caveats = caveats
	return out
}

func proofRank(proof string) int {
	switch proof {
	case ProofHTTPHost:
		return 5
	case ProofTLSSNI:
		return 4
	case ProofTLSOuter:
		return 3
	case ProofDNSAnswer:
		return 2
	case ProofDNSQuery:
		return 1
	default:
		return 0
	}
}

// DomainTraffic aggregates observed bytes and transactions per attributed name.
// Bytes stay in the layers they were measured in: a report must never present
// an IP-layer byte count as an application-layer size.
type DomainTraffic struct {
	Domain            string                    `json:"domain"`
	Proof             string                    `json:"proof"`
	Observed          bool                      `json:"observed"`
	Inferred          bool                      `json:"inferred"`
	SharedIP          bool                      `json:"shared_ip,omitempty"`
	UploadIPBytes     uint64                    `json:"upload_ip_bytes"`
	DownloadIPBytes   uint64                    `json:"download_ip_bytes"`
	UploadPayload     uint64                    `json:"upload_tcp_payload_bytes"`
	DownloadPayload   uint64                    `json:"download_tcp_payload_bytes"`
	UniquePayload     uint64                    `json:"unique_tcp_payload_bytes"`
	RetransmitPayload uint64                    `json:"retransmitted_tcp_payload_bytes"`
	Requests          int                       `json:"requests"`
	CompleteTx        int                       `json:"complete_transactions"`
	IncompleteTx      int                       `json:"incomplete_transactions"`
	StatusCounts      map[string]int            `json:"status_counts,omitempty"`
	Phases            map[string]PhaseByteSplit `json:"phases,omitempty"`
	ServerIPs         []string                  `json:"server_ips,omitempty"`
	Caveats           []string                  `json:"caveats,omitempty"`
}

// BoundIdentity returns the name that may be attached to the flow, the proof
// kind, and whether the name was observed or inferred. Unbound evidence never
// names traffic, so an unbound attribution yields the unknown bucket.
func BoundIdentity(attr Attribution) (domain, proof string, observed, inferred, bound bool) {
	for _, e := range attr.Evidence {
		if !e.Bound {
			continue
		}
		return e.Domain, e.Proof, e.Observed, e.Inferred, true
	}
	return UnknownDomain, ProofUnknown, false, false, false
}

// TrafficLedger keeps per-name totals. Unknown is a real bucket, not a zero.
type TrafficLedger struct {
	mu       sync.Mutex
	byDomain map[string]*DomainTraffic
}

func NewTrafficLedger() *TrafficLedger {
	return &TrafficLedger{byDomain: map[string]*DomainTraffic{}}
}

// Add applies one flow observation. attribution may be untitled, in which case
// the bytes land in the unknown bucket instead of being dropped.
func (l *TrafficLedger) Add(attribution Attribution, uploadIP, downloadIP, uploadPayload, downloadPayload, uniquePayload, retransmitPayload uint64, request bool, status string, complete bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	keys := []string(nil)
	proof, observed, inferred, shared := ProofUnknown, false, false, false
	caveats := []string(nil)
	for _, e := range attribution.Evidence {
		// Only evidence bound to this address may name the traffic; a DNS query
		// by the same client is kept as context but never renames the flow.
		if !e.Bound {
			continue
		}
		keys = append(keys, e.Domain)
		if proof == ProofUnknown {
			proof, observed, inferred = e.Proof, e.Observed, e.Inferred
		}
	}
	shared = attribution.SharedIP
	caveats = attribution.Caveats
	if len(keys) == 0 {
		keys = []string{UnknownDomain}
	}
	for _, key := range keys {
		row := l.byDomain[key]
		if row == nil {
			row = &DomainTraffic{Domain: key, Proof: ProofUnknown, StatusCounts: map[string]int{}}
			l.byDomain[key] = row
		}
		row.UploadIPBytes += uploadIP
		row.DownloadIPBytes += downloadIP
		row.UploadPayload += uploadPayload
		row.DownloadPayload += downloadPayload
		row.UniquePayload += uniquePayload
		row.RetransmitPayload += retransmitPayload
		if request {
			row.Requests++
			if complete {
				row.CompleteTx++
			} else {
				row.IncompleteTx++
			}
		}
		if status != "" {
			row.StatusCounts[status]++
		}
		if attribution.ServerIP != "" && !contains(row.ServerIPs, attribution.ServerIP) {
			row.ServerIPs = append(row.ServerIPs, attribution.ServerIP)
		}
		if proof != ProofUnknown {
			row.Proof, row.Observed, row.Inferred = proof, observed, inferred
		}
		if shared {
			row.SharedIP = true
		}
		for _, c := range caveats {
			if !contains(row.Caveats, c) {
				row.Caveats = append(row.Caveats, c)
			}
		}
	}
}

// Domains returns the ranking by observed download payload, with unknown last.
func (l *TrafficLedger) Domains() []DomainTraffic {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]DomainTraffic, 0, len(l.byDomain))
	for _, v := range l.byDomain {
		cp := *v
		out = append(out, cp)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Domain == UnknownDomain {
			return false
		}
		if out[j].Domain == UnknownDomain {
			return true
		}
		if out[i].DownloadPayload != out[j].DownloadPayload {
			return out[i].DownloadPayload > out[j].DownloadPayload
		}
		return out[i].Domain < out[j].Domain
	})
	return out
}

// Snapshot exposes the current attribution state for reports, including how
// many DNS answers and names are held, so a report can show that the model was
// fed rather than empty.
func (a *Attributor) Snapshot() map[string]any {
	a.mu.Lock()
	defer a.mu.Unlock()
	domains := map[string]bool{}
	for _, ans := range a.answers {
		domains[ans.domain] = true
	}
	for _, r := range a.sni {
		domains[r.name] = true
	}
	for _, r := range a.hosts {
		domains[r.name] = true
	}
	return map[string]any{"dns_answers": len(a.answers), "dns_queries": len(a.queries), "tls_sni_records": len(a.sni),
		"http_host_records": len(a.hosts), "distinct_names": len(domains),
		"evidence_cap_answers": a.maxAnswers, "evidence_cap_names": a.maxNames,
		"dns_window_cap_seconds": int(maxDNSWindow / time.Second)}
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}
