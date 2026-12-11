package media

import (
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// TransactionRecord is the subset of one HTTP transaction the report needs. It
// carries no URL, no header text beyond cache-relevant fields, and no payload.
type TransactionRecord struct {
	At             time.Time `json:"at"`
	Phase          string    `json:"phase,omitempty"`
	Domain         string    `json:"domain"`
	Proof          string    `json:"proof"`
	SharedIP       bool      `json:"shared_ip,omitempty"`
	TargetHMAC     string    `json:"target_hmac,omitempty"`
	ETagHMAC       string    `json:"etag_hmac,omitempty"`
	Method         string    `json:"method,omitempty"`
	Status         int       `json:"status,omitempty"`
	PathClass      string    `json:"path_class,omitempty"`
	HasRange       bool      `json:"has_range"`
	Range          string    `json:"range,omitempty"`
	ContentRange   string    `json:"content_range,omitempty"`
	DeclaredLength int64     `json:"declared_content_length"`
	DeclaredKnown  bool      `json:"declared_content_length_known"`
	ObservedBytes  uint64    `json:"observed_tcp_payload_bytes"`
	PayloadKnown   bool      `json:"observed_payload_known"`
	ContentType    string    `json:"content_type,omitempty"`
	CacheControl   string    `json:"cache_control,omitempty"`
	Paired         bool      `json:"request_response_paired"`
	FlowID         string    `json:"flow_id"`
	ServerIP       string    `json:"server_ip"`
}

// TransactionRing keeps the transactions a report needs in bounded memory. A
// truncation is reported, never hidden.
type TransactionRing struct {
	mu       sync.Mutex
	capacity int
	items    []TransactionRecord
	dropped  int
}

func NewTransactionRing(capacity int) *TransactionRing {
	if capacity < 64 {
		capacity = 64
	}
	return &TransactionRing{capacity: capacity}
}

func (r *TransactionRing) Add(rec TransactionRecord) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.items) >= r.capacity {
		// Drop the oldest so the report always covers the most recent window.
		drop := len(r.items) - r.capacity + 1
		r.items = append(r.items[drop:], rec)
		r.dropped += drop
		return
	}
	r.items = append(r.items, rec)
}

func (r *TransactionRing) Records() []TransactionRecord {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]TransactionRecord(nil), r.items...)
}

func (r *TransactionRing) Dropped() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.dropped
}

func (r *TransactionRing) Len() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.items)
}

// DomainAnalysis is one row of the HTTP analysis table.
type DomainAnalysis struct {
	Domain               string            `json:"domain"`
	Proof                string            `json:"proof"`
	Observed             bool              `json:"name_observed"`
	Inferred             bool              `json:"name_inferred"`
	SharedIP             bool              `json:"shared_ip,omitempty"`
	Transactions         int               `json:"transactions"`
	Methods              map[string]int    `json:"methods,omitempty"`
	Statuses             map[string]int    `json:"statuses,omitempty"`
	RangeRequests        int               `json:"range_requests"`
	Responses206         int               `json:"responses_206"`
	Responses304         int               `json:"responses_304"`
	Responses200         int               `json:"responses_200"`
	PathClasses          map[string]int    `json:"path_class_counts,omitempty"`
	ContentTypes         map[string]int    `json:"content_type_counts,omitempty"`
	CacheDirectives      map[string]int    `json:"cache_control_directives,omitempty"`
	DeclaredLengthTotal  int64             `json:"declared_content_length_total"`
	DeclaredKnownCount   int               `json:"declared_content_length_seen"`
	ObservedPayloadTotal uint64            `json:"observed_tcp_payload_bytes_total"`
	PayloadKnownCount    int               `json:"observed_payload_seen"`
	ETagDistinct         int               `json:"etag_distinct_values"`
	ETagReuseTx          int               `json:"etag_reuse_transactions"`
	Connections          int               `json:"tcp_connections"`
	ReusedConnections    int               `json:"reused_connections"`
	TransactionsOnReused int               `json:"transactions_on_reused_connections"`
	Phases               map[string]int    `json:"phases,omitempty"`
	RepeatCandidates     []RepeatCandidate `json:"repeat_candidates,omitempty"`
	Caveats              []string          `json:"caveats,omitempty"`
}

// RepeatCandidate is a candidate, never a conclusion. Each kind states what it
// does not prove.
type RepeatCandidate struct {
	Kind      string    `json:"kind"`
	Domain    string    `json:"domain"`
	Phases    []string  `json:"phases,omitempty"`
	Detail    string    `json:"detail,omitempty"`
	FirstAt   time.Time `json:"first_at,omitempty"`
	AgainAt   time.Time `json:"again_at,omitempty"`
	NotProven string    `json:"not_proven"`
}

const (
	CandidateETagReuse    = "etag_reused"
	CandidateRangeOverlap = "content_range_overlap"
	CandidateTargetRepeat = "same_target_re-requested"
	CandidateSilentPhase  = "phase_without_new_request"
)

// Analyze turns transaction records into per-name analysis rows.
func Analyze(records []TransactionRecord) []DomainAnalysis {
	type state struct {
		row     DomainAnalysis
		flows   map[string]int
		etags   map[string][]TransactionRecord
		targets map[string][]TransactionRecord
		ranges  []rangeWindow
	}
	byName := map[string]*state{}
	for _, rec := range records {
		name := rec.Domain
		if name == "" {
			name = UnknownDomain
		}
		s := byName[name]
		if s == nil {
			s = &state{
				row: DomainAnalysis{Domain: name, Proof: rec.Proof, SharedIP: rec.SharedIP, Observed: rec.Proof == ProofHTTPHost || rec.Proof == ProofTLSSNI,
					Inferred: rec.Proof != ProofHTTPHost && rec.Proof != ProofTLSSNI,
					Methods:  map[string]int{}, Statuses: map[string]int{}, PathClasses: map[string]int{},
					ContentTypes: map[string]int{}, CacheDirectives: map[string]int{}, Phases: map[string]int{}},
				flows:   map[string]int{},
				etags:   map[string][]TransactionRecord{},
				targets: map[string][]TransactionRecord{},
			}
			byName[name] = s
		}
		s.row.Transactions++
		if rec.Method != "" {
			s.row.Methods[rec.Method]++
		}
		if rec.Status != 0 {
			s.row.Statuses[strconv.Itoa(rec.Status)]++
			switch rec.Status {
			case 200:
				s.row.Responses200++
			case 206:
				s.row.Responses206++
			case 304:
				s.row.Responses304++
			}
		}
		if rec.HasRange {
			s.row.RangeRequests++
		}
		if rec.PathClass != "" {
			s.row.PathClasses[rec.PathClass]++
		}
		if rec.ContentType != "" {
			s.row.ContentTypes[rec.ContentType]++
		}
		for _, d := range cacheDirectives(rec.CacheControl) {
			s.row.CacheDirectives[d]++
		}
		if rec.DeclaredKnown {
			s.row.DeclaredLengthTotal += rec.DeclaredLength
			s.row.DeclaredKnownCount++
		}
		if rec.PayloadKnown {
			s.row.ObservedPayloadTotal += rec.ObservedBytes
			s.row.PayloadKnownCount++
		}
		if rec.Phase != "" {
			s.row.Phases[rec.Phase]++
		}
		if rec.FlowID != "" {
			s.flows[rec.FlowID]++
		}
		if rec.ETagHMAC != "" {
			s.etags[rec.ETagHMAC] = append(s.etags[rec.ETagHMAC], rec)
		}
		if rec.TargetHMAC != "" {
			s.targets[rec.TargetHMAC] = append(s.targets[rec.TargetHMAC], rec)
		}
		if w, ok := parseContentRange(rec.ContentRange); ok {
			s.ranges = append(s.ranges, rangeWindow{start: w[0], end: w[1], rec: rec})
		}
	}
	out := make([]DomainAnalysis, 0, len(byName))
	for _, s := range byName {
		for _, n := range s.flows {
			if n > 1 {
				s.row.ReusedConnections++
				s.row.TransactionsOnReused += n
			}
		}
		s.row.Connections = len(s.flows)
		for tag, list := range s.etags {
			s.row.ETagDistinct++
			if len(list) > 1 {
				s.row.ETagReuseTx += len(list)
				s.row.RepeatCandidates = append(s.row.RepeatCandidates, RepeatCandidate{
					Kind: CandidateETagReuse, Domain: s.row.Domain, Phases: phaseSpan(list),
					Detail:  "etag " + shortTag(tag) + " seen on " + strconv.Itoa(len(list)) + " transactions",
					FirstAt: list[0].At, AgainAt: list[len(list)-1].At,
					NotProven: "一个相同的 ETag HMAC 只说明响应头里的校验串相同；不能证明客户端复用了缓存、也不能证明是同一文件或服务端命中",
				})
			}
		}
		for tag, list := range s.targets {
			if len(list) > 1 {
				s.row.RepeatCandidates = append(s.row.RepeatCandidates, RepeatCandidate{
					Kind: CandidateTargetRepeat, Domain: s.row.Domain, Phases: phaseSpan(list),
					Detail:  "同一请求目标 HMAC " + shortTag(tag) + " 出现 " + strconv.Itoa(len(list)) + " 次",
					FirstAt: list[0].At, AgainAt: list[len(list)-1].At,
					NotProven: "URL 只以 HMAC 保存；重复目标不等于重复下载，也不等于重复的是同一份内容",
				})
			}
		}
		for _, c := range overlapCandidates(s.ranges) {
			c.Domain = s.row.Domain
			s.row.RepeatCandidates = append(s.row.RepeatCandidates, c)
		}
		sort.Slice(s.row.RepeatCandidates, func(i, j int) bool {
			a, b := s.row.RepeatCandidates[i], s.row.RepeatCandidates[j]
			if a.Kind != b.Kind {
				return a.Kind < b.Kind
			}
			return a.AgainAt.Before(b.AgainAt)
		})
		s.row.Caveats = append(s.row.Caveats, nameCaveat(s.row.Proof))
		out = append(out, s.row)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Domain == UnknownDomain {
			return false
		}
		if out[j].Domain == UnknownDomain {
			return true
		}
		if out[i].Transactions != out[j].Transactions {
			return out[i].Transactions > out[j].Transactions
		}
		return out[i].Domain < out[j].Domain
	})
	return out
}

func nameCaveat(proof string) string {
	switch proof {
	case ProofHTTPHost:
		return "名称来自明文 HTTP Host 头，直接观测；但 HTTP 明文本身不代表内容已解密"
	case ProofTLSSNI:
		return "名称来自 ClientHello SNI，TLS 内容未解密，请求与响应不可见"
	case ProofTLSOuter:
		return "名称只是 ECH 外层认证名，真实服务名不可见"
	case ProofDNSAnswer:
		return "名称由 TTL 内的 DNS 响应推断，不是该连接上直接观测到的名字"
	default:
		return "无法命名：没有绑定到该地址的名称证据"
	}
}

type rangeWindow struct {
	start, end int64
	rec        TransactionRecord
}

// overlapCandidates finds responses whose declared byte windows overlap at
// different times - the observable sign of a re-fetch of the same range.
func overlapCandidates(windows []rangeWindow) []RepeatCandidate {
	sort.Slice(windows, func(i, j int) bool { return windows[i].start < windows[j].start })
	var out []RepeatCandidate
	for i := 0; i < len(windows); i++ {
		for j := i + 1; j < len(windows); j++ {
			a, b := windows[i], windows[j]
			if b.start > a.end {
				break
			}
			// The same observation must not be paired with itself. The same flow
			// declaring the same window at a different time is exactly the
			// repeat signal, so it stays a candidate.
			if a.rec.At.Equal(b.rec.At) {
				continue
			}
			lo, hi := b.start, a.end
			if b.end < hi {
				hi = b.end
			}
			out = append(out, RepeatCandidate{
				Kind: CandidateRangeOverlap, Phases: phaseSpan([]TransactionRecord{a.rec, b.rec}),
				Detail:  "声明字节区间 " + strconv.FormatInt(lo, 10) + "-" + strconv.FormatInt(hi, 10) + " 在不同时刻重复",
				FirstAt: a.rec.At, AgainAt: b.rec.At,
				NotProven: "字节区间重叠只说明两次响应声明了同一区段；是否为同一次播放、是否由客户端缓存命中，均不可从被动观测判定",
			})
		}
	}
	if len(out) > 16 {
		out = out[:16]
	}
	return out
}

func parseContentRange(v string) ([2]int64, bool) {
	// "bytes 100-199/500"
	fields := strings.Fields(v)
	if len(fields) < 2 || !strings.EqualFold(fields[0], "bytes") {
		return [2]int64{}, false
	}
	spec := fields[1]
	part := strings.SplitN(spec, "/", 2)[0]
	bounds := strings.SplitN(part, "-", 2)
	if len(bounds) != 2 {
		return [2]int64{}, false
	}
	lo, err1 := strconv.ParseInt(strings.TrimSpace(bounds[0]), 10, 64)
	hi, err2 := strconv.ParseInt(strings.TrimSpace(bounds[1]), 10, 64)
	if err1 != nil || err2 != nil || hi < lo {
		return [2]int64{}, false
	}
	return [2]int64{lo, hi}, true
}

func cacheDirectives(v string) []string {
	if v == "" {
		return nil
	}
	var out []string
	for _, part := range strings.Split(v, ",") {
		part = strings.TrimSpace(strings.ToLower(part))
		if part == "" {
			continue
		}
		if i := strings.IndexByte(part, '='); i > 0 {
			part = part[:i]
		}
		out = append(out, part)
	}
	return out
}

func phaseSpan(list []TransactionRecord) []string {
	seen := map[string]bool{}
	var out []string
	for _, r := range list {
		if r.Phase != "" && !seen[r.Phase] {
			seen[r.Phase] = true
			out = append(out, r.Phase)
		}
	}
	return out
}

func shortTag(hmac string) string {
	if len(hmac) <= 12 {
		return hmac
	}
	return hmac[:12]
}

// CountTransactionsPerPhase is used to detect a playing-without-request phase:
// traffic was observed but no new HTTP transaction appeared.
func CountTransactionsPerPhase(rows []PhaseTotals) map[string]int {
	out := map[string]int{}
	for _, r := range rows {
		out[r.Phase] = r.Requests
	}
	return out
}
