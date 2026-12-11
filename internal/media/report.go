package media

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// LossLayers reports the five independent loss layers separately. Collapsing
// them into one "dropped packets" number is the single easiest way to make a
// gateway measurement lie.
type LossLayers struct {
	AFPacketSocketDropped uint64 `json:"afpacket_socket_dropped"`
	AFPacketKnown         bool   `json:"afpacket_counter_available"`
	InterfaceDropped      uint64 `json:"interface_dropped"`
	InterfaceMissed       uint64 `json:"interface_missed"`
	InterfaceErrors       uint64 `json:"interface_errors"`
	InterfacePackets      uint64 `json:"interface_rx_packets_since_start"`
	InterfaceKnown        bool   `json:"interface_counter_available"`
	TCPRetransmissions    uint64 `json:"tcp_retransmitted_segments_observed"`
	TCPDuplicateSegments  uint64 `json:"tcp_duplicate_segments"`
	TCPWindowOverflows    uint64 `json:"tcp_window_overflows"`
	TCPDiscardedBytes     uint64 `json:"tcp_undelivered_buffered_bytes"`
	TCPTrailingAcks       uint64 `json:"tcp_trailing_acks_not_tracked"`
	QueueDropped          uint64 `json:"persistence_queue_dropped"`
	QueuePeak             int    `json:"persistence_queue_peak"`
	QueueCapacity         int    `json:"persistence_queue_capacity"`
	SQLiteWriteErrors     uint64 `json:"sqlite_write_errors"`
	SQLitePruneErrors     uint64 `json:"sqlite_prune_errors"`
	FramesTruncated       uint64 `json:"frames_truncated"`
	TimestampsMissing     uint64 `json:"packets_without_timestamp"`
	TimestampSource       string `json:"timestamp_source"`
}

// ExperimentMeta identifies what was observed and by which process.
type ExperimentMeta struct {
	StartedAt    time.Time `json:"started_at"`
	EndedAt      time.Time `json:"ended_at"`
	Interface    string    `json:"interface"`
	ClientIP     string    `json:"client_ip"`
	ClientIPv6   string    `json:"client_ipv6,omitempty"`
	ClientMAC    string    `json:"client_mac"`
	Ports        string    `json:"ports"`
	DatabasePath string    `json:"database"`
	APIAddress   string    `json:"api_address"`
	Samples      int       `json:"resource_samples"`
}

// ResourceRecord carries the process and machine resource record. A peak sample
// is not a minimum, so the lowest free memory is computed from the samples
// instead of read from whichever sample peaked elsewhere.
type ResourceRecord struct {
	Samples                int     `json:"samples"`
	MonitorIntervalSeconds float64 `json:"monitor_interval_seconds"`
	ClockJump              bool    `json:"clock_jump"`
	Peak                   Sample  `json:"peak_sample"`
	Latest                 Sample  `json:"latest_sample"`
	MinMemAvailableBytes   uint64  `json:"min_mem_available_bytes"`
	MinMemKnown            bool    `json:"min_mem_available_known"`
}

// MinAvailable returns the lowest available memory seen in the samples.
func MinAvailable(samples []Sample) (uint64, bool) {
	var best uint64
	have := false
	for _, s := range samples {
		if s.MemAvailableBytes == 0 {
			continue
		}
		if !have || s.MemAvailableBytes < best {
			best, have = s.MemAvailableBytes, true
		}
	}
	return best, have
}

// Report is the whole experiment result: timeline, per-phase bytes, HTTP
// analysis, resource record and the loss ledger.
type Report struct {
	GeneratedAt  time.Time         `json:"generated_at"`
	Experiment   ExperimentMeta    `json:"experiment"`
	Integrity    *bool             `json:"capture_integrity"`
	IntegrityWhy []string          `json:"integrity_problems,omitempty"`
	StopReasons  []string          `json:"stop_reasons,omitempty"`
	Loss         LossLayers        `json:"loss_layers"`
	Resource     ResourceRecord    `json:"resource"`
	Limits       Limits            `json:"limits"`
	Timeline     map[string]any    `json:"timeline"`
	PhaseRanges  []PhaseRange      `json:"phase_ranges"`
	Phases       []PhaseTotals     `json:"phase_totals"`
	Domains      []DomainAnalysis  `json:"http_analysis"`
	PhaseDomains []DomainTraffic   `json:"phase_domain_split"`
	Candidates   []RepeatCandidate `json:"repeat_play_candidates"`
	Transactions struct {
		Held       int `json:"transactions_in_report"`
		Dropped    int `json:"transactions_older_than_report_window"`
		Paired     int `json:"paired_transactions"`
		Incomplete int `json:"incomplete_transactions"`
	} `json:"transactions"`
	Notes []string `json:"notes"`
}

// SilentPhaseCandidates marks phases where traffic was observed but no new HTTP
// transaction appeared. That combination is what a client-side cache hit or a
// continuing stream would look like from outside, and nothing more.
func SilentPhaseCandidates(ranges []PhaseRange, rows []PhaseTotals) []RepeatCandidate {
	var out []RepeatCandidate
	for _, row := range rows {
		if row.Phase == unclassifiedPhase || row.Requests > 0 {
			continue
		}
		if row.Packets == 0 && row.UploadIPBytes == 0 && row.DownloadIPBytes == 0 {
			continue
		}
		var span *PhaseRange
		for i := range ranges {
			if ranges[i].Phase == row.Phase {
				span = &ranges[i]
				break
			}
		}
		detail := fmt.Sprintf("阶段 %s 观测到 %d 个包 / 下行 %s 字节 / 上行 %s 字节，但没有新的 HTTP 事务",
			row.Phase, row.Packets, formatUInt(row.DownloadIPBytes), formatUInt(row.UploadIPBytes))
		c := RepeatCandidate{Kind: CandidateSilentPhase, Domain: UnknownDomain, Phases: []string{row.Phase},
			Detail:    detail,
			NotProven: "没有新事务不等于命中缓存：可能是服务端持续推送、客户端本地缓存播放，或 HTTP 事务发生在其他端口/其他协议（TLS、QUIC）上"}
		if span != nil {
			c.FirstAt, c.AgainAt = span.Start, span.End
		}
		out = append(out, c)
	}
	return out
}

// MergeCandidates folds phase-level candidates into the per-name rows so the
// report shows both views without duplicating work.
func MergeCandidates(perDomain []DomainAnalysis, phaseLevel []RepeatCandidate) []RepeatCandidate {
	all := append([]RepeatCandidate(nil), phaseLevel...)
	for _, d := range perDomain {
		all = append(all, d.RepeatCandidates...)
	}
	sort.Slice(all, func(i, j int) bool {
		if all[i].Kind != all[j].Kind {
			return all[i].Kind < all[j].Kind
		}
		if all[i].Domain != all[j].Domain {
			return all[i].Domain < all[j].Domain
		}
		return all[i].AgainAt.Before(all[j].AgainAt)
	})
	return all
}

// StandardNotes are the statements every run carries, so the limits of the
// method travel with the data instead of living in a separate document.
func StandardNotes() []string {
	return []string{
		"被动观测：没有 MITM，没有解密 TLS，没有保存任何 URL、Cookie、Authorization 或响应内容",
		"声明长度（Content-Length）是服务端声明值，不等于实际观测字节，更不等于文件大小",
		"观测 TCP payload 字节是被重组交付的字节，含 HTTP 头与 chunk 框架，不含 IP/TCP 头，也不含重传",
		"IP 层字节含 IP/TCP 头与重传，只用于流量规模判断，不能当作应用层大小",
		"重复播放相关条目均为候选（candidate），不构成客户端缓存命中或 CDN 命中证据",
		"域名归因区分直接观测（HTTP Host / ClientHello SNI）与推断（TTL 内 DNS 响应）；共享地址不会归因到单一域名",
		"阶段边界来自内核包接收时间（当采集报告内核时间戳可用时），否则为墙上时钟并标记 boundary_uncertain",
		"重传统计按 TCP 流聚合，不按阶段拆分，按阶段拆分需要每包分类而非现有计数器",
		"本实验为单次授权被动观测，不修改生产 DNS、防火墙、路由、NAT、AP 或既有服务",
	}
}

// WriteReport writes the report into a fresh timestamped subdirectory and returns
// the path plus the files written. Nothing is overwritten.
func WriteReport(dir string, r Report, samples []Sample) (string, []string, error) {
	if dir == "" {
		return "", nil, fmt.Errorf("report directory required")
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return "", nil, err
	}
	name := r.GeneratedAt.UTC().Format("20060102-150405")
	path := filepath.Join(dir, name)
	// A report run never overwrites an earlier one. On a name collision the next
	// suffix is used, so a re-generation keeps both results.
	for attempt := 2; ; attempt++ {
		err := os.Mkdir(path, 0o750)
		if err == nil {
			break
		}
		if !errors.Is(err, os.ErrExist) || attempt > 64 {
			return "", nil, err
		}
		path = filepath.Join(dir, fmt.Sprintf("%s-%d", name, attempt))
	}
	jsonBytes, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return "", nil, err
	}
	timeline, err := json.MarshalIndent(map[string]any{"generated_at": r.GeneratedAt, "ranges": r.PhaseRanges,
		"timeline": r.Timeline, "phase_totals": r.Phases}, "", "  ")
	if err != nil {
		return "", nil, err
	}
	files := map[string][]byte{
		"report.json":   jsonBytes,
		"report.md":     RenderMarkdown(r),
		"timeline.json": timeline,
	}
	var sb strings.Builder
	for _, s := range samples {
		line, err := json.Marshal(s)
		if err != nil {
			return "", nil, err
		}
		sb.Write(line)
		sb.WriteByte('\n')
	}
	files["samples.jsonl"] = []byte(sb.String())
	names := make([]string, 0, len(files))
	sums := make([]string, 0, len(files))
	for _, fname := range sortedKeys(files) {
		full := filepath.Join(path, fname)
		if err := os.WriteFile(full, files[fname], 0o640); err != nil {
			return "", nil, err
		}
		sum := sha256.Sum256(files[fname])
		sums = append(sums, hex.EncodeToString(sum[:])+"  "+fname)
		names = append(names, full)
	}
	sumList := strings.Join(sums, "\n") + "\n"
	if err := os.WriteFile(filepath.Join(path, "CHECKSUMS.txt"), []byte(sumList), 0o640); err != nil {
		return "", nil, err
	}
	return path, append(names, filepath.Join(path, "CHECKSUMS.txt")), nil
}

func sortedKeys(m map[string][]byte) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// RenderMarkdown produces the human-readable experiment report.
func RenderMarkdown(r Report) []byte {
	var b strings.Builder
	b.WriteString("# PiNet 媒体流量实验报告\n\n")
	fmt.Fprintf(&b, "生成时间：%s\n\n", r.GeneratedAt.UTC().Format(time.RFC3339Nano))
	b.WriteString("## 实验范围\n\n")
	b.WriteString("| 项目 | 值 |\n| --- | --- |\n")
	fmt.Fprintf(&b, "| 开始 / 结束 | %s / %s |\n", r.Experiment.StartedAt.Format(time.RFC3339), r.Experiment.EndedAt.Format(time.RFC3339))
	fmt.Fprintf(&b, "| 观测时长 | %.1f 秒 |\n", r.Experiment.EndedAt.Sub(r.Experiment.StartedAt).Seconds())
	fmt.Fprintf(&b, "| 接口 | %s |\n", r.Experiment.Interface)
	fmt.Fprintf(&b, "| 客户端 IPv4 / IPv6 | %s / %s |\n", r.Experiment.ClientIP, dash(r.Experiment.ClientIPv6))
	fmt.Fprintf(&b, "| 客户端 MAC | %s |\n", r.Experiment.ClientMAC)
	fmt.Fprintf(&b, "| 观测端口 | %s |\n", r.Experiment.Ports)
	fmt.Fprintf(&b, "| 独立数据库 | %s |\n", r.Experiment.DatabasePath)
	fmt.Fprintf(&b, "| 管理 API（仅回环） | %s |\n", r.Experiment.APIAddress)
	fmt.Fprintf(&b, "| 资源采样数 | %d |\n", r.Experiment.Samples)
	fmt.Fprintf(&b, "| 停止原因 | %s |\n", joinOr(r.StopReasons, "（未停止）"))
	fmt.Fprintf(&b, "| 采集完整性 | %s |\n", integrityLabel(r.Integrity))
	if len(r.IntegrityWhy) > 0 {
		fmt.Fprintf(&b, "| 完整性问题 | %s |\n", strings.Join(r.IntegrityWhy, "; "))
	}

	b.WriteString("\n## 丢包与数据完整性（五层分别统计）\n\n")
	b.WriteString("| 层 | 计数 | 计数器可用 | 含义 |\n| --- | --- | --- | --- |\n")
	fmt.Fprintf(&b, "| AF_PACKET 套接字 | %d | %s | 内核交给捕获套接字时丢弃的包 |\n", r.Loss.AFPacketSocketDropped, yesNo(r.Loss.AFPacketKnown))
	fmt.Fprintf(&b, "| 网卡 / 驱动 | 丢 %d / 溢出 %d / 错误 %d | %s | 接口级计数，含本机所有流量 |\n",
		r.Loss.InterfaceDropped, r.Loss.InterfaceMissed, r.Loss.InterfaceErrors, yesNo(r.Loss.InterfaceKnown))
	fmt.Fprintf(&b, "| TCP 重组 | 重传段 %d / 重复段 %d / 窗口溢出 %d / 未交付字节 %d / 尾随 ACK %d | 是 | 流重组层的观测与丢弃 |\n",
		r.Loss.TCPRetransmissions, r.Loss.TCPDuplicateSegments, r.Loss.TCPWindowOverflows, r.Loss.TCPDiscardedBytes, r.Loss.TCPTrailingAcks)
	fmt.Fprintf(&b, "| 持久化队列 | 丢弃 %d（峰值 %d / 容量 %d） | 是 | 采集线程与 SQLite 写入之间的有界队列 |\n",
		r.Loss.QueueDropped, r.Loss.QueuePeak, r.Loss.QueueCapacity)
	fmt.Fprintf(&b, "| SQLite | 写错误 %d / 清理错误 %d | 是 | 事务写入失败 |\n", r.Loss.SQLiteWriteErrors, r.Loss.SQLitePruneErrors)
	fmt.Fprintf(&b, "| 帧截断 / 缺时间戳 | %d / %d | 是 | 帧缓冲不足或时间戳缺失（缺失包不参与时间归因） |\n",
		r.Loss.FramesTruncated, r.Loss.TimestampsMissing)
	fmt.Fprintf(&b, "| 时间戳来源 | %s | - | 包时间时钟 |\n", r.Loss.TimestampSource)

	peak, latest := r.Resource.Peak, r.Resource.Latest
	b.WriteString("\n## 资源与保护阈值\n\n")
	fmt.Fprintf(&b, "采样 %d 次，间隔 %.3f 秒；时钟跳变：%v。\n\n", r.Resource.Samples, r.Resource.MonitorIntervalSeconds, r.Resource.ClockJump)
	b.WriteString("| 项目 | 观测峰值 | 停止阈值 |\n| --- | --- | --- |\n")
	fmt.Fprintf(&b, "| 采集进程 RSS（最近 / 历史峰值） | %s / %s | 超过 %s 停止 |\n",
		formatUInt(latest.ProcessRSSBytes), formatUInt(peak.ProcessRSSPeakByte), formatBytes(int64(r.Limits.RSSLimitBytes)))
	fmt.Fprintf(&b, "| 采集进程 CPU（单核比例） | %.1f%% | 连续 %.0f 秒超过 %.0f%% 停止 |\n",
		peak.ProcessCPUPercent, r.Limits.ProcessCPUHold.Seconds(), r.Limits.ProcessCPUPercent)
	fmt.Fprintf(&b, "| 整机 CPU | %.1f%% | 机器剩余能力受可用内存与温度共同约束 |\n", peak.MachineCPUPercent)
	fmt.Fprintf(&b, "| CPU 温度 | %s | 超过 %s 停止 |\n", formatMilliC(peak), formatMilliCValue(r.Limits.TempLimitMilliC))
	fmt.Fprintf(&b, "| 节流标志 | %s | 出现节流位即记录 |\n", throttleLabel(peak))
	if r.Resource.MinMemKnown {
		fmt.Fprintf(&b, "| 可用内存（采样最低值） | %s | 低于 %s 停止 |\n", formatUInt(r.Resource.MinMemAvailableBytes), formatBytes(int64(r.Limits.MinAvailableBytes)))
	} else {
		b.WriteString("| 可用内存（采样最低值） | 未知 | 低于 " + formatBytes(int64(r.Limits.MinAvailableBytes)) + " 停止 |\n")
	}
	fmt.Fprintf(&b, "| 持久化队列峰值深度 | %d（容量 %d） | 连续 %d 次采样达到 %d%% 停止 |\n",
		peak.QueueMaxDepth, peak.QueueCapacity, r.Limits.QueueHighConsec, r.Limits.QueueHighPercent)
	fmt.Fprintf(&b, "| 活跃 TCP 流 / 事务 | %d / %d | 上限由启动配置决定 |\n", peak.ActiveFlows, peak.ActiveTransactions)

	b.WriteString("\n## 阶段时间线（按内核包时间归因）\n\n")
	b.WriteString("| 阶段 | 开始 | 结束 | 时长(s) | 边界时钟 | 边界不确定 | 包数 | IP 上行 | IP 下行 | payload 上行 | payload 下行 | HTTP 事务 |\n")
	b.WriteString("| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |\n")
	total := PhaseTotals{}
	for i, span := range r.PhaseRanges {
		row := PhaseTotals{Phase: span.Phase}
		if i < len(r.Phases) {
			row = r.Phases[i]
		}
		fmt.Fprintf(&b, "| %s | %s | %s | %.1f | %s | %v | %d | %s | %s | %s | %s | %d |\n",
			span.Phase, span.Start.Format("15:04:05.000"), span.End.Format("15:04:05.000"), span.Duration,
			span.ClockSource, span.Uncertain, row.Packets, formatUInt(row.UploadIPBytes), formatUInt(row.DownloadIPBytes),
			formatUInt(row.UploadPayload), formatUInt(row.DownloadPayload), row.Requests)
		total.Packets += row.Packets
		total.UploadIPBytes += row.UploadIPBytes
		total.DownloadIPBytes += row.DownloadIPBytes
		total.UploadPayload += row.UploadPayload
		total.DownloadPayload += row.DownloadPayload
		total.Requests += row.Requests
	}
	fmt.Fprintf(&b, "| 合计 | - | - | - | - | - | %d | %s | %s | %s | %s | %d |\n", total.Packets,
		formatUInt(total.UploadIPBytes), formatUInt(total.DownloadIPBytes), formatUInt(total.UploadPayload),
		formatUInt(total.DownloadPayload), total.Requests)
	for _, row := range r.Phases {
		if row.Phase == unclassifiedPhase {
			fmt.Fprintf(&b, "| %s | - | - | - | - | - | %d | %s | %s | %s | %s | %d |\n", row.Phase, row.Packets,
				formatUInt(row.UploadIPBytes), formatUInt(row.DownloadIPBytes), formatUInt(row.UploadPayload),
				formatUInt(row.DownloadPayload), row.Requests)
		}
	}
	if notes := timelineNotes(r); len(notes) > 0 {
		b.WriteString("\n边界说明：\n\n")
		for _, n := range notes {
			fmt.Fprintf(&b, "- %s\n", n)
		}
	}

	b.WriteString("\n## HTTP 分析（按域名）\n\n")
	b.WriteString("| 域名 | 名称来源 | 观测/推断 | 事务 | 方法 | 状态码 | Range 请求 | 206 | 304 | 声明长度合计 | 观测 payload 合计 | 不同 ETag | ETag 复用事务 | 连接数 | 复用连接 |\n")
	b.WriteString("| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |\n")
	for _, d := range r.Domains {
		fmt.Fprintf(&b, "| %s | %s | %s | %d | %s | %s | %d | %d | %d | %s | %s | %d | %d | %d | %d |\n",
			d.Domain, d.Proof, nameKind(d), d.Transactions, joinCounts(d.Methods), joinCounts(d.Statuses),
			d.RangeRequests, d.Responses206, d.Responses304, formatBytes(d.DeclaredLengthTotal), formatUInt(d.ObservedPayloadTotal),
			d.ETagDistinct, d.ETagReuseTx, d.Connections, d.ReusedConnections)
	}
	b.WriteString("\n每个域名的缓存指令、内容类型与路径类别见 `report.json` 的 `http_analysis` 字段。\n\n")
	for _, d := range r.Domains {
		if len(d.CacheDirectives) == 0 && len(d.ContentTypes) == 0 && len(d.PathClasses) == 0 {
			continue
		}
		fmt.Fprintf(&b, "- %s：缓存指令 %s；内容类型 %s；路径类别 %s\n", d.Domain,
			joinCounts(d.CacheDirectives), joinCounts(d.ContentTypes), joinCounts(d.PathClasses))
	}

	b.WriteString("\n## 重复播放候选（不是结论）\n\n")
	if len(r.Candidates) == 0 {
		b.WriteString("本次未产生候选条目。\n")
	} else {
		b.WriteString("| 类型 | 域名 | 涉及阶段 | 观测细节 | 首次 | 再次 | 不能证明 |\n| --- | --- | --- | --- | --- | --- | --- |\n")
		for _, c := range r.Candidates {
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s | %s |\n", c.Kind, c.Domain, joinOr(c.Phases, "-"), c.Detail,
				c.FirstAt.Format("15:04:05.000"), c.AgainAt.Format("15:04:05.000"), c.NotProven)
		}
	}

	b.WriteString("\n## 方法边界（本次报告不做出的主张）\n\n")
	for _, n := range r.Notes {
		fmt.Fprintf(&b, "- %s\n", n)
	}
	b.WriteString("\n## 事务覆盖\n\n")
	fmt.Fprintf(&b, "报告内保留 %d 条事务，早期超出保留窗口的 %d 条已计入但不在报告内；请求响应已配对 %d 条，不完整 %d 条。\n",
		r.Transactions.Held, r.Transactions.Dropped, r.Transactions.Paired, r.Transactions.Incomplete)
	fmt.Fprintf(&b, "\n所有数值可在 `report.json`、`timeline.json`、`samples.jsonl` 中复核；校验和见 `CHECKSUMS.txt`。\n")
	return []byte(b.String())
}

func timelineNotes(r Report) []string {
	var out []string
	for _, span := range r.PhaseRanges {
		for _, c := range span.Caveats {
			out = append(out, span.Phase+": "+c)
		}
	}
	return out
}

func integrityLabel(v *bool) string {
	if v == nil {
		return "未评估（实验未在正常流程内结束，完整性未计算）"
	}
	if *v {
		return "完整（各层均无丢包）"
	}
	return "不完整（见完整性问题列表）"
}

func nameKind(d DomainAnalysis) string {
	switch {
	case d.Observed:
		return "直接观测"
	case d.Inferred:
		return "推断"
	default:
		return "未知"
	}
}

func joinCounts(m map[string]int) string {
	if len(m) == 0 {
		return "-"
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s:%d", k, m[k]))
	}
	return strings.Join(parts, " ")
}

func joinOr(list []string, fallback string) string {
	if len(list) == 0 {
		return fallback
	}
	return strings.Join(list, "; ")
}

func yesNo(v bool) string {
	if v {
		return "是"
	}
	return "否（该计数器在本平台不可用，未按 0 处理）"
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func formatBytes(v int64) string {
	abs := v
	if abs < 0 {
		abs = -abs
	}
	switch {
	case abs >= 1<<30:
		return fmt.Sprintf("%.2f GiB", float64(v)/(1<<30))
	case abs >= 1<<20:
		return fmt.Sprintf("%.2f MiB", float64(v)/(1<<20))
	case abs >= 1<<10:
		return fmt.Sprintf("%.2f KiB", float64(v)/(1<<10))
	default:
		return strconv.FormatInt(v, 10) + " B"
	}
}

func formatUInt(v uint64) string { return formatBytes(int64(v)) }

func formatMilliC(s Sample) string {
	if !s.TemperatureKnown {
		return "该平台未提供温度读数（未按 0 处理）"
	}
	return formatMilliCValue(s.TemperatureMilliC)
}

func formatMilliCValue(v int64) string {
	return strconv.FormatFloat(float64(v)/1000, 'f', 1, 64) + "°C"
}

func throttleLabel(s Sample) string {
	if s.ThrottleBits == "" {
		return "无读数"
	}
	return s.ThrottleBits
}
