<script setup lang="ts">
import { onMounted, onUnmounted, ref } from 'vue'
type Flow = { id: string; timestamp: string; client_ip: string; client_mac?: string; destination_ip: string; source_port: number; destination_port: number; interface: string; method: string; host: string; target_hmac: string; path_class: string; range?: string; status: number | null; content_range?: string; declared_content_length: number | null; actual_tcp_payload_bytes_observed: number | null; completion: string; content_type?: string; cache_control?: string; etag_hmac?: string; last_modified?: string; age?: string; request_response_status: string; flow_id: string; capture_source: string }
type Stats = Record<string, number | string | boolean | null | Record<string, number | string> | undefined>
const flows = ref<Flow[]>([]), stats = ref<Stats>({}), error = ref(''), page = ref(1), total = ref(0), paused = ref(false)
const host = ref(''), client = ref(''), method = ref(''), status = ref(''), pathClass = ref(''), rangeOnly = ref(false), start = ref(''), end = ref('')
const capacity = ref('')
const na = 'unavailable'
function stat(k: string) { const v = stats.value[k]; return v === null || v === undefined ? na : String(v) }
function bytes(n: number | null) { return n === null || n === undefined ? na : n >= 1048576 ? (n / 1048576).toFixed(2) + ' MiB' : n >= 1024 ? (n / 1024).toFixed(1) + ' KiB' : n + ' B' }
async function refresh() {
  try {
    const q = new URLSearchParams({ page: String(page.value), page_size: '50' })
    if (host.value) q.set('host', host.value)
    if (client.value) q.set('client_ip', client.value)
    if (method.value) q.set('method', method.value)
    if (status.value) q.set('status', status.value)
    if (pathClass.value) q.set('path_class', pathClass.value)
    if (rangeOnly.value) q.set('range_only', 'true')
    if (start.value) q.set('start_time', new Date(start.value).toISOString())
    if (end.value) q.set('end_time', new Date(end.value).toISOString())
    const [r, s] = await Promise.all([fetch('/api/http/flows?' + q, { cache: 'no-store' }), fetch('/api/http/stats', { cache: 'no-store' })])
    if (!r.ok || !s.ok) throw new Error(`数据源不可用 (${r.status}/${s.status})`)
    const data = await r.json()
    flows.value = data.flows; total.value = data.total; stats.value = await s.json(); error.value = ''
  } catch (e) { error.value = e instanceof Error ? e.message : '数据源不可用' }
}
let timer: ReturnType<typeof setInterval> | undefined
onMounted(() => { refresh(); timer = setInterval(() => { if (!paused.value) refresh() }, 5000) })
onUnmounted(() => { if (timer) clearInterval(timer) })
function search() { page.value = 1; refresh() }
function onlyCaptureClient() { const v = stats.value.capture_client_ip; if (typeof v === 'string') { client.value = v; search() } }
function statusLabel(f: Flow) { return f.request_response_status === 'paired' ? '请求响应已关联' : f.request_response_status === 'request_only' ? '仅观察到请求' : '响应不完整' }
</script>
<template><section class="panel" style="margin-top:22px" id="http-audit"><div class="panel-title"><div><h2>HTTP 审计</h2><p>仅明文 HTTP/1.x 被动观察。HTTPS/QUIC 不解密；URL、Cookie、Authorization、正文与 ETag 原值不显示。</p></div><button @click="paused = !paused">{{ paused ? '恢复自动刷新' : '暂停刷新' }}</button></div>
<p class="footnote">采集：{{ stat('collector_running') === 'true' ? '运行中' : stat('capture_configured') === 'false' ? '未配置' : '未运行' }} · 接口 {{ stat('capture_interface') }} · 客户端 {{ stat('capture_client_ip') }}{{ stats.capture_client_ipv6 ? ' / ' + stats.capture_client_ipv6 : '' }} · 端口 {{ stat('capture_ports') }} · 保留 {{ stat('retention_days') }} 天 · 队列上限 {{ stat('queue_capacity') }} · 批量 {{ stat('batch_size') }}。声明 Content-Length 是响应声明长度；观测字节包含 HTTP 头与 chunk 框架，不等于下载文件大小。</p>
<div class="capabilities"><article><span>持久化交易 / 关联 / 不完整</span><strong>{{ stat('persisted_total') }} / {{ stat('persisted_paired') }} / {{ stat('persisted_incomplete') }}</strong></article><article><span>解析请求 / 响应</span><strong>{{ stat('parsed_requests') }} / {{ stat('parsed_responses') }}</strong></article><article><span>队列深度 / 最大 / 丢弃</span><strong>{{ stat('queue_depth') }} / {{ stat('queue_max_depth') }} / {{ stat('queue_dropped') }}</strong></article><article><span>SQLite 失败 / 批次数</span><strong>{{ stat('sqlite_write_errors') }} / {{ stat('sqlite_write_batches') }}</strong></article><article><span>内核丢包 / 非 HTTP 包</span><strong>{{ stat('packet_dropped') }} / {{ stat('non_http_packets') }}</strong></article><article><span>TCP 重传 / 重复 / 无法验证</span><strong>{{ stat('tcp_retransmissions') }} / {{ stat('tcp_duplicate_retransmissions') }} / {{ stat('tcp_unverifiable_retransmissions') }}</strong></article><article><span>跟踪流 / 流表拒绝</span><strong>{{ stat('active_flows') }} / {{ stat('flow_limit_rejections') }}</strong></article><article><span>SQLite 写入延迟 P50/P95/P99 ms</span><strong>{{ stats.sqlite_write_latency_ms ? Object.values(stats.sqlite_write_latency_ms as Record<string, number>).map(v => typeof v === 'number' ? v.toFixed(1) : v).join(' / ') : na }}</strong></article></div>
<p v-if="stats.persisted_counts_stale" class="footnote">持久化合计取自上一次成功查询（{{ stats.persisted_counts_age_seconds }} 秒前）：本次 SQLite 合计查询超过 300 ms 未完成，实时采集计数不受影响。</p>
<div class="policy-toolbar"><label>Host<input class="policy-input" v-model="host" placeholder="例如 iot102.music.126.net"></label><label>客户端 IP<input class="policy-input" v-model="client" placeholder="车辆或其他客户端"></label><button class="inline-action" @click="onlyCaptureClient" :disabled="typeof stats.capture_client_ip !== 'string'">只看采集客户端</button><label>方法<input class="policy-input" v-model="method" placeholder="GET/HEAD"></label><label>状态码<input class="policy-input" v-model="status" placeholder="200/206/304"></label><label>资源类别<select v-model="pathClass"><option value="">全部</option><option value="audio_extension">音频后缀</option><option value="image_extension">图片后缀</option><option value="video_extension">视频后缀</option><option value="unknown">未知</option></select></label><label>仅 Range<input type="checkbox" v-model="rangeOnly"></label><label>开始<input class="policy-input" type="datetime-local" v-model="start"></label><label>结束<input class="policy-input" type="datetime-local" v-model="end"></label><button @click="search">筛选</button><span>第 {{ page }} 页 · 共 {{ total }} 条</span><button :disabled="page === 1" @click="page--; refresh()">上一页</button><button :disabled="page * 50 >= total" @click="page++; refresh()">下一页</button></div>
<p v-if="error" class="footnote">{{ error }}；仅本机或 SSH 隧道访问，且尚无用户认证。</p>
<div v-else class="table-wrap connection-table"><table><thead><tr><th>时间</th><th>客户端 IP / MAC</th><th>Host</th><th>方法 / 状态</th><th>关联</th><th>Range / Content-Range</th><th>声明长度</th><th>观测 TCP payload 字节</th><th>类型 / 缓存</th><th>类别（后缀提示）</th></tr></thead><tbody><tr v-for="f in flows" :key="f.id"><td>{{ new Date(f.timestamp).toLocaleString() }}</td><td>{{ f.client_ip }} / {{ f.client_mac || '不可用' }}</td><td>{{ f.host }}</td><td>{{ f.method }} / {{ f.status ?? na }}</td><td>{{ statusLabel(f) }}</td><td>{{ f.range || '—' }} / {{ f.content_range || '—' }}</td><td>{{ f.declared_content_length === null || f.declared_content_length === undefined ? na : bytes(f.declared_content_length) }}</td><td>{{ bytes(f.actual_tcp_payload_bytes_observed) }}</td><td>{{ f.content_type || '不可用' }} · {{ f.cache_control || '无 Cache-Control' }} · Age {{ f.age || '无' }} · ETag HMAC {{ f.etag_hmac ? f.etag_hmac.slice(0, 8) + '…' : '无' }}</td><td>{{ f.path_class }}</td></tr></tbody></table></div>
<p class="footnote">HTTP 已解析仅适用于明文 HTTP/1；HTTPS、ECH 与 QUIC 内容不可见。重传统计为观测候选，不等于网络质量结论；无法获得的数据标记为不可用而不是 0。</p></section></template>
