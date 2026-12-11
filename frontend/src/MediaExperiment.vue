<script setup lang="ts">
import { onMounted, onUnmounted, ref } from 'vue'

type PhaseRange = { phase: string; start: string; end: string; duration_seconds: number; clock_source: string; boundary_uncertain: boolean; caveats?: string[] }
type PhaseRow = { phase: string; boundary_uncertain: boolean; clock_source?: string; observed_packets: number; upload_ip_bytes: number; download_ip_bytes: number; upload_tcp_payload_bytes: number; download_tcp_payload_bytes: number; http_requests: number; status_counts?: Record<string, number>; notes?: string[] }
type Analysis = { domain: string; proof: string; name_observed: boolean; name_inferred: boolean; shared_ip?: boolean; transactions: number; methods?: Record<string, number>; statuses?: Record<string, number>; range_requests: number; responses_206: number; responses_304: number; responses_200: number; declared_content_length_total: number; observed_tcp_payload_bytes_total: number; etag_distinct_values: number; etag_reuse_transactions: number; tcp_connections: number; reused_connections: number; phases?: Record<string, number>; caveats?: string[] }
type Candidate = { kind: string; domain: string; phases?: string[]; detail?: string; not_proven: string }
type Source = { name: string; base_url?: string; configured: boolean; available: boolean; last_error?: string; fetched_records: number; usable_records: number; truncated?: boolean }
type Loss = { afpacket_socket_dropped: number; afpacket_counter_available: boolean; interface_dropped: number; interface_missed: number; interface_errors: number; interface_counter_available: boolean; tcp_retransmitted_segments_observed: number; tcp_window_overflows: number; tcp_undelivered_buffered_bytes: number; persistence_queue_dropped: number; persistence_queue_peak: number; persistence_queue_capacity: number; sqlite_write_errors: number; frames_truncated: number; packets_without_timestamp: number; timestamp_source: string }
type Sample = { at: string; process_rss_bytes: number; process_rss_peak_bytes: number; process_cpu_pct_of_one_core: number; machine_cpu_pct: number; temperature_mc: number; temperature_known: boolean; throttle: string; mem_available_bytes: number; queue_depth: number; queue_max_depth: number }
type Report = { generated_at: string; capture_integrity: boolean | null; integrity_problems?: string[]; stop_reasons?: string[]; loss_layers: Loss; resource: { samples: number; monitor_interval_seconds: number; clock_jump: boolean; peak_sample: Sample; latest_sample: Sample; min_mem_available_bytes: number; min_mem_available_known: boolean }; limits: Record<string, string | number>; http_analysis: Analysis[]; repeat_play_candidates: Candidate[]; transactions: { transactions_in_report: number; transactions_older_than_report_window: number; paired_transactions: number; incomplete_transactions: number }; notes: string[] }

const available = ref(false), unavailableNote = ref('')
const running = ref(false), stopped = ref(false), stopReasons = ref<string[]>([]), integrity = ref<boolean | null>(null)
const ranges = ref<PhaseRange[]>([]), phases = ref<PhaseRow[]>([]), byteNotes = ref<string[]>([])
const kernelBoundaries = ref<string[]>([]), uncertainBoundaries = ref<string[]>([]), timestampSource = ref('')
const analysis = ref<Analysis[]>([]), candidates = ref<Candidate[]>([]), sources = ref<Source[]>([])
const loss = ref<Loss | null>(null), resource = ref<Report['resource'] | null>(null), limits = ref<Record<string, string | number>>({})
const transactions = ref<{ transactions_in_report: number; transactions_older_than_report_window: number; paired_transactions: number; incomplete_transactions: number } | null>(null)
const notes = ref<string[]>([]), error = ref(''), paused = ref(false), reportTime = ref('')
const na = '不可用'

function proofLabel(p: string) {
  return ({ http_host_header: 'HTTP Host 头（直接观测）', tls_clienthello_sni: 'ClientHello SNI（观测到名字，内容未解密）', tls_outer_sni_only: 'ECH 外层名（真实服务名不可见）', dns_answer_ttl_window: 'DNS 响应（TTL 内推断）', dns_query_observed: '仅见 DNS 查询（未绑定该地址）', unknown: '无法命名' } as Record<string, string>)[p] ?? p
}
function candidateLabel(k: string) {
  return ({ etag_reused: 'ETag 校验串重复', content_range_overlap: '声明字节区间重叠', 'same_target_re-requested': '同一请求目标重复', phase_without_new_request: '该阶段有流量但无新事务' } as Record<string, string>)[k] ?? k
}
function bytes(n: number | undefined | null) { return n === undefined || n === null ? na : n >= 1048576 ? (n / 1048576).toFixed(2) + ' MiB' : n >= 1024 ? (n / 1024).toFixed(1) + ' KiB' : n + ' B' }
function temp(s: Sample | undefined) { return s && s.temperature_known ? (s.temperature_mc / 1000).toFixed(1) + ' °C' : na }
function count(m: Record<string, number> | undefined) { return m && Object.keys(m).length ? Object.entries(m).map(([k, v]) => `${k}:${v}`).join(' ') : na }

async function refresh() {
  try {
    const [state, phaseData, report] = await Promise.all([
      fetch('/api/media/state', { cache: 'no-store' }),
      fetch('/api/media/phases', { cache: 'no-store' }),
      fetch('/api/media/report', { cache: 'no-store' })
    ])
    if (state.status === 404 || phaseData.status === 404 || report.status === 404) {
      available.value = false
      unavailableNote.value = '实验进程未运行：阶段、归因与报告由独立的 pinet-media 进程提供（默认 127.0.0.1:18092）。本页不会自行启动采集。'
      return
    }
    if (!state.ok || !phaseData.ok || !report.ok) throw new Error(`实验 API 不可用 (${state.status}/${phaseData.status}/${report.status})`)
    const s = await state.json(), p = await phaseData.json(), r: Report = await report.json()
    available.value = true; unavailableNote.value = ''
    running.value = !!s.running; stopped.value = !!s.stopped
    stopReasons.value = Array.isArray(s.stop_reasons) ? s.stop_reasons : []
    integrity.value = s.capture_integrity === true ? true : s.capture_integrity === false ? false : null
    ranges.value = p.ranges ?? []; phases.value = p.phases ?? []
    byteNotes.value = p.byte_layer_notes ?? []
    kernelBoundaries.value = p.kernel_precise_boundaries ?? []; uncertainBoundaries.value = p.uncertain_boundaries ?? []
    timestampSource.value = String(p.timestamp_source ?? na)
    analysis.value = r.http_analysis ?? []; candidates.value = r.repeat_play_candidates ?? []
    loss.value = r.loss_layers ?? null; resource.value = r.resource ?? null; limits.value = r.limits ?? {}
    transactions.value = r.transactions ?? null; notes.value = r.notes ?? []; reportTime.value = r.generated_at ?? ''
    sources.value = []
    try { const d = await (await fetch('/api/media/domains', { cache: 'no-store' })).json(); sources.value = d.sources ?? [] } catch { /* 证据来源缺失只影响归因，不影响主表 */ }
    error.value = ''
  } catch (e) { error.value = e instanceof Error ? e.message : '实验 API 不可用' }
}
let timer: ReturnType<typeof setInterval> | undefined
onMounted(() => { refresh(); timer = setInterval(() => { if (!paused.value) refresh() }, 5000) })
onUnmounted(() => { if (timer) clearInterval(timer) })
</script>
<template><section class="panel" style="margin-top:22px" id="media-experiment">
  <div class="panel-title"><div><h2>媒体流量实验</h2><p>独立实验进程的阶段时间线、按内核包时间的字节分层、域名归因与 HTTP 分析。不解密 TLS，不保存 URL、正文或凭据。</p></div><button @click="paused = !paused">{{ paused ? '恢复自动刷新' : '暂停刷新' }}</button></div>
  <p v-if="!available" class="footnote">{{ unavailableNote }}</p>
  <p v-if="error" class="footnote">{{ error }}；仅本机或 SSH 隧道访问，且尚无用户认证。</p>
  <template v-if="available">
    <p class="footnote">状态：{{ running ? '运行中' : stopped ? '已结束' : '未运行' }} · 停止原因：{{ stopReasons.length ? stopReasons.join('；') : '无' }} · 采集完整性：{{ integrity === null ? '未评估' : integrity ? '完整' : '不完整（有丢包）' }} · 报告生成：{{ reportTime || na }} · 报文时刻来源：{{ timestampSource }} · 内核精确边界：{{ kernelBoundaries.length ? kernelBoundaries.join(', ') : '无' }} · 不确定边界：{{ uncertainBoundaries.length ? uncertainBoundaries.join(', ') : '无' }}</p>
    <div class="capabilities">
      <article><span>阶段区间</span><strong>{{ ranges.length }}</strong></article>
      <article><span>域名分析行</span><strong>{{ analysis.length }}</strong></article>
      <article><span>重复播放候选</span><strong>{{ candidates.length }}</strong></article>
      <article><span>报告内事务 / 已配对 / 不完整</span><strong>{{ transactions ? transactions.transactions_in_report + ' / ' + transactions.paired_transactions + ' / ' + transactions.incomplete_transactions : na }}</strong></article>
      <article><span>超出报告窗口的事务</span><strong>{{ transactions ? transactions.transactions_older_than_report_window : na }}</strong></article>
      <article><span>资源采样次数 / 间隔</span><strong>{{ resource ? resource.samples + ' / ' + resource.monitor_interval_seconds + ' s' : na }}</strong></article>
      <article><span>采集 RSS 最近 / 峰值</span><strong>{{ resource ? bytes(resource.latest_sample?.process_rss_bytes) + ' / ' + bytes(resource.peak_sample?.process_rss_peak_bytes) : na }}</strong></article>
      <article><span>采集 CPU 峰值（单核）</span><strong>{{ resource ? resource.peak_sample?.process_cpu_pct_of_one_core?.toFixed(1) + ' %' : na }}</strong></article>
      <article><span>CPU 温度峰值</span><strong>{{ resource ? temp(resource.peak_sample) : na }}</strong></article>
      <article><span>节流标志</span><strong>{{ resource?.peak_sample?.throttle || na }}</strong></article>
      <article><span>可用内存最低</span><strong>{{ resource ? (resource.min_mem_available_known ? bytes(resource.min_mem_available_bytes) : na) : na }}</strong></article>
      <article><span>时钟跳变</span><strong>{{ resource ? (resource.clock_jump ? '出现过' : '无') : na }}</strong></article>
    </div>
    <div v-if="loss" class="capabilities">
      <article><span>AF_PACKET 套接字丢包</span><strong>{{ loss.afpacket_counter_available ? loss.afpacket_socket_dropped : na }}</strong></article>
      <article><span>网卡丢包 / 溢出 / 错包</span><strong>{{ loss.interface_counter_available ? loss.interface_dropped + ' / ' + loss.interface_missed + ' / ' + loss.interface_errors : na }}</strong></article>
      <article><span>TCP 重传段 / 窗口溢出 / 未交付字节</span><strong>{{ loss.tcp_retransmitted_segments_observed }} / {{ loss.tcp_window_overflows }} / {{ loss.tcp_undelivered_buffered_bytes }}</strong></article>
      <article><span>持久化队列 峰值 / 容量 / 丢弃</span><strong>{{ loss.persistence_queue_peak }} / {{ loss.persistence_queue_capacity }} / {{ loss.persistence_queue_dropped }}</strong></article>
      <article><span>SQLite 写错误 / 清理错误</span><strong>{{ loss.sqlite_write_errors }}</strong></article>
      <article><span>截断帧 / 缺时间戳包</span><strong>{{ loss.frames_truncated }} / {{ loss.packets_without_timestamp }}</strong></article>
    </div>
    <h3>阶段时间线（边界按内核包接收时间）</h3>
    <table class="data"><thead><tr><th>阶段</th><th>开始</th><th>结束</th><th>时长</th><th>边界时钟</th><th>边界不确定</th><th>观测包</th><th>IP 上行</th><th>IP 下行</th><th>payload 上行</th><th>payload 下行</th><th>HTTP 事务</th><th>状态码</th></tr></thead>
      <tbody><tr v-for="(r, i) in ranges" :key="r.phase"><td>{{ r.phase }}</td><td>{{ r.start }}</td><td>{{ r.end }}</td><td>{{ r.duration_seconds?.toFixed(1) }}</td><td>{{ r.clock_source }}</td><td>{{ r.boundary_uncertain ? '是' : '否' }}</td>
        <td>{{ phases[i]?.observed_packets ?? 0 }}</td><td>{{ bytes(phases[i]?.upload_ip_bytes) }}</td><td>{{ bytes(phases[i]?.download_ip_bytes) }}</td>
        <td>{{ bytes(phases[i]?.upload_tcp_payload_bytes) }}</td><td>{{ bytes(phases[i]?.download_tcp_payload_bytes) }}</td><td>{{ phases[i]?.http_requests ?? 0 }}</td><td>{{ count(phases[i]?.status_counts) }}</td></tr>
        <tr v-for="p in phases.filter(x => x.phase === 'unattributed_by_time')" :key="p.phase"><td>{{ p.phase }}</td><td colspan="4">包时间落在所有阶段之外</td><td>-</td><td>{{ p.observed_packets }}</td><td>{{ bytes(p.upload_ip_bytes) }}</td><td>{{ bytes(p.download_ip_bytes) }}</td><td>{{ bytes(p.upload_tcp_payload_bytes) }}</td><td>{{ bytes(p.download_tcp_payload_bytes) }}</td><td>{{ p.http_requests }}</td><td>{{ count(p.status_counts) }}</td></tr>
      </tbody></table>
    <p v-for="p in phases.filter(x => x.notes && x.notes.length)" :key="'n' + p.phase" class="footnote">{{ p.phase }}：{{ (p.notes || []).join('；') }}</p>
    <p v-for="r in ranges.filter(x => x.caveats && x.caveats.length)" :key="'c' + r.phase" class="footnote">{{ r.phase }} 边界：{{ (r.caveats || []).join('；') }}</p>
    <p v-if="byteNotes.length" class="footnote">{{ byteNotes.join('；') }}</p>
    <h3>域名与流量归因</h3>
    <table class="data"><thead><tr><th>域名</th><th>名称来源</th><th>观测/推断</th><th>事务</th><th>方法</th><th>状态码</th><th>Range 请求</th><th>206</th><th>304</th><th>声明长度合计</th><th>观测 payload 合计</th><th>不同 ETag</th><th>ETag 复用</th><th>连接 / 复用</th><th>阶段分布</th></tr></thead>
      <tbody><tr v-for="a in analysis" :key="a.domain"><td>{{ a.domain }}<template v-if="a.shared_ip"> (共享地址)</template></td><td>{{ proofLabel(a.proof) }}</td><td>{{ a.name_observed ? '直接观测' : a.name_inferred ? '推断' : '未知' }}</td>
        <td>{{ a.transactions }}</td><td>{{ count(a.methods) }}</td><td>{{ count(a.statuses) }}</td><td>{{ a.range_requests }}</td><td>{{ a.responses_206 }}</td><td>{{ a.responses_304 }}</td>
        <td>{{ bytes(a.declared_content_length_total) }}</td><td>{{ bytes(a.observed_tcp_payload_bytes_total) }}</td><td>{{ a.etag_distinct_values }}</td><td>{{ a.etag_reuse_transactions }}</td>
        <td>{{ a.tcp_connections }} / {{ a.reused_connections }}</td><td>{{ a.phases ? Object.entries(a.phases).map(([k, v]) => k + ':' + v).join(' ') : na }}</td></tr></tbody></table>
    <p v-for="a in analysis.filter(x => x.caveats && x.caveats.length)" :key="'ac' + a.domain" class="footnote">{{ a.domain }}：{{ (a.caveats || []).join('；') }}</p>
    <h3>重复播放候选（不是结论）</h3>
    <p v-if="!candidates.length" class="footnote">本次未产生候选条目。</p>
    <table v-else class="data"><thead><tr><th>类型</th><th>域名</th><th>涉及阶段</th><th>观测细节</th><th>不能证明</th></tr></thead>
      <tbody><tr v-for="c in candidates" :key="c.kind + c.domain + (c.detail || '')"><td>{{ candidateLabel(c.kind) }}</td><td>{{ c.domain }}</td><td>{{ (c.phases || []).join(' → ') || na }}</td><td>{{ c.detail }}</td><td>{{ c.not_proven }}</td></tr></tbody></table>
    <h3>证据来源</h3>
    <table class="data"><thead><tr><th>来源</th><th>已配置</th><th>可用</th><th>已读记录 / 可用记录</th><th>截断</th><th>最近错误</th></tr></thead>
      <tbody><tr v-for="s in sources" :key="s.name"><td>{{ s.name }}</td><td>{{ s.configured ? '是' : '否' }}</td><td>{{ s.available ? '是' : '否' }}</td><td>{{ s.fetched_records }} / {{ s.usable_records }}</td><td>{{ s.truncated ? '是' : '否' }}</td><td>{{ s.last_error || '无' }}</td></tr></tbody></table>
    <p v-if="!sources.length" class="footnote">未配置 DNS/TLS 证据来源：域名只能靠明文 HTTP Host，DNS 推断不可用。</p>
    <h3>方法边界</h3>
    <ul><li v-for="n in notes" :key="n">{{ n }}</li></ul>
  </template>
</section></template>
