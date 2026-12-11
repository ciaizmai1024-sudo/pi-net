<script setup lang="ts">
import { onMounted, onUnmounted, ref } from 'vue'
import TLSAudit from './TLSAudit.vue'
import HTTPAudit from './HTTPAudit.vue'
import MediaExperiment from './MediaExperiment.vue'

type Dashboard = {
  status: 'not_ready' | 'ready'
  message: string
  capabilities: Record<string, string>
}
type NetworkInterface = { name: string; index: number; mtu: number; up: boolean; loopback: boolean; hardware_address?: string; addresses?: string[]; rx_bytes: number; tx_bytes: number }
type APClient = { mac: string; ipv4?: string; ipv6?: string[]; ipv6_status: string; hostname?: string; rssi_dbm?: number; connected_seconds?: number; rx_bytes?: number; tx_bytes?: number }
type Connection = { client_mac: string; client_ip: string; destination_ip: string; domain?: string; domain_source?: string; protocol: string; source_port?: number; destination_port?: number; state: string; upload_bytes: number; download_bytes: number; upload_packets:number; download_packets:number; byte_counters_available:boolean; nat: boolean }
type DNSQuery = { timestamp: string; client_mac: string; client_ip: string; resolver_ip: string; domain: string; type: string; response_code?: string; latency_ms?: number; answer_count?: number }
type PolicyRule = {mac:string;access:'allow'|'deny'|'default';block_internet:boolean;disabled?:boolean;decision:{association_allowed:boolean;association_reason:string;internet_allowed:boolean;internet_reason:string}}
type DomainPattern='exact'|'wildcard'|'regex'
type DomainPolicyRule={domain:string;match_type:DomainPattern;disabled:boolean;effect:'block_match'|'allow_match'|'inactive'}
type PolicyDraft = {ap_mode:'open'|'allowlist';rules:{mac:string;access:'allow'|'deny'|'default';block_internet:boolean;disabled:boolean}[];domain_mode:'blacklist'|'allowlist';domain_rules:{domain:string;match_type:DomainPattern;disabled:boolean}[]}
type PolicyPreview = {ap_mode:'open'|'allowlist';domain_mode:'blacklist'|'allowlist';enforced:boolean;enforcement:string;mac_enforced:boolean;mac_enforcement:string;domain_enforced:boolean;domain_enforcement:string;editable:boolean;rules:PolicyRule[];domain_rules:DomainPolicyRule[]}
type MetricSample = { timestamp: string; cpu_usage_percent?: number; memory_total_bytes: number; memory_available_bytes: number; disk_total_bytes: number; disk_available_bytes: number; cpu_temperature_c?: number; core_voltage_v?: number; power_voltage_nominal_v?: number; under_voltage_now?: boolean }
type SystemSnapshot = { hostname: string; os: string; architecture: string; cpus: number; cpu_counters: Record<string, number>; memory_total_bytes: number; memory_available_bytes: number; disk_total_bytes: number; disk_available_bytes: number; cpu_temperature_c: number | null; core_voltage_v: number | null; power_voltage_nominal_v: number | null; under_voltage_now: boolean | null; under_voltage_occurred: boolean | null }

const result = ref('正在检查本机 API…')
const dashboard = ref<Dashboard | null>(null)
const interfaces = ref<NetworkInterface[]>([])
const system = ref<SystemSnapshot | null>(null)
const apClients = ref<APClient[]>([])
const clientRates = ref<Record<string,{rx:number;tx:number}>>({})
const clientInventoryError = ref(false)
const connections = ref<Connection[]>([])
const connectionInventoryError = ref(false)
const dnsQueries = ref<DNSQuery[]>([])
const dnsInventoryError = ref(false)
const policyPreview = ref<PolicyPreview|null>(null)
const policyDraft = ref<PolicyDraft|null>(null)
const policyError = ref('')
const policySaveMessage = ref('')
const policySaving=ref(false)
const connectionRates = ref<Record<string,{up:number;down:number}>>({})
const cpuUsage = ref<number | null>(null)
const rates = ref<Record<string, { rx: number; tx: number }>>({})
const error = ref('')
const connected = ref(false)
const labels: Record<string, string> = { system: '系统状态', interfaces: '网络接口', clients: 'AP 客户端', traffic: '流量统计', connections: '连接监控', dns: 'DNS 事件', firewall: '防火墙', proxy: '代理', capture: '数据包抓取', history: '历史统计', policy: 'AP 访问策略', domain_filter: '域名拦截' }
function stateLabel(state: string) { return ({ available: '只读可用', unavailable: '未接入', read_only_not_connected: '未连接', not_configured: '未配置', not_implemented: '未实现', dry_run_only: '仅预览 · 未执行', dns_enforced: 'DNS 域名拦截已启用', hostapd_enforced: 'hostapd MAC 准入已执行' } as Record<string, string>)[state] ?? state }
let events: EventSource | undefined
let controller: AbortController | undefined
let poller: ReturnType<typeof setInterval> | undefined
let previousAt = 0
let previousCounters: Record<string, { rx: number; tx: number }> = {}
let previousCPU: Record<string, number> | undefined
let previousClientAt = 0
let previousClientCounters: Record<string,{rx:number;tx:number}> = {}
let previousConnectionAt = 0
let previousConnectionCounters: Record<string,{up:number;down:number}> = {}
const resourceHistory = ref<{cpu:number|null;temperature:number|null;voltage:number|null}[]>([])
const historySamples = ref<MetricSample[]>([])
const historyRange = ref<'1h'|'24h'|'7d'>('1h')
const historyError = ref('')
let historyPoller: ReturnType<typeof setInterval> | undefined
let historyLastAt = 0
let policyLastAt=0

async function refresh() {
  controller?.abort()
  controller = new AbortController()
  error.value = ''
  try {
    const [response, interfaceResponse, systemResponse, clientResponse, connectionResponse, dnsResponse] = await Promise.all([
      fetch('/api/dashboard', { signal: controller.signal, cache: 'no-store' }),
      fetch('/api/interfaces', { signal: controller.signal, cache: 'no-store' }),
      fetch('/api/system', { signal: controller.signal, cache: 'no-store' }),
      fetch('/api/clients', { signal: controller.signal, cache: 'no-store' }),
      fetch('/api/connections', { signal: controller.signal, cache: 'no-store' }),
      fetch('/api/dns/queries', { signal: controller.signal, cache: 'no-store' }),
    ])
    if (!response.ok) throw new Error(`Dashboard HTTP ${response.status}`)
    dashboard.value = await response.json() as Dashboard
    if (dashboard.value.capabilities.history === 'available' && Date.now()-historyLastAt>30000) void refreshHistory()
    if(['dry_run_only','hostapd_enforced'].includes(dashboard.value.capabilities.policy)&&!policyPreview.value&&Date.now()-policyLastAt>30000)void refreshPolicy()
    if (interfaceResponse.ok) {
      const next = await interfaceResponse.json() as NetworkInterface[]
      const now = Date.now()
      const elapsed = (now - previousAt) / 1000
      const nextRates: Record<string, { rx: number; tx: number }> = {}
      if (previousAt && elapsed > 0) for (const item of next) {
        const previous = previousCounters[item.name]
        if (previous && item.rx_bytes >= previous.rx && item.tx_bytes >= previous.tx) {
          nextRates[item.name] = { rx: (item.rx_bytes - previous.rx) / elapsed, tx: (item.tx_bytes - previous.tx) / elapsed }
        }
      }
      rates.value = nextRates
      previousCounters = Object.fromEntries(next.map(item => [item.name, { rx: item.rx_bytes, tx: item.tx_bytes }]))
      previousAt = now
      interfaces.value = next
    } else interfaces.value = []
    if (clientResponse.ok) {
      const next = await clientResponse.json() as APClient[]
      const now = Date.now(), elapsed = (now-previousClientAt)/1000
      const nextRates: Record<string,{rx:number;tx:number}> = {}
      if(previousClientAt&&elapsed>0)for(const client of next){
        const previous=previousClientCounters[client.mac]
        if(previous&&client.rx_bytes!==undefined&&client.tx_bytes!==undefined&&client.rx_bytes>=previous.rx&&client.tx_bytes>=previous.tx)nextRates[client.mac]={rx:(client.rx_bytes-previous.rx)/elapsed,tx:(client.tx_bytes-previous.tx)/elapsed}
      }
      clientRates.value=nextRates
      previousClientCounters=Object.fromEntries(next.filter(c=>c.rx_bytes!==undefined&&c.tx_bytes!==undefined).map(c=>[c.mac,{rx:c.rx_bytes!,tx:c.tx_bytes!}]))
      previousClientAt=now;apClients.value=next;clientInventoryError.value=false
    } else { apClients.value=[]; clientRates.value={}; previousClientAt=0; previousClientCounters={}; clientInventoryError.value=true }
    if (connectionResponse.ok) {
      const next = await connectionResponse.json() as Connection[]
      const now = Date.now(), elapsed = (now-previousConnectionAt)/1000
      const nextRates: Record<string,{up:number;down:number}> = {}
      if(previousConnectionAt&&elapsed>0)for(const flow of next){const key=connectionKey(flow),previous=previousConnectionCounters[key];if(flow.byte_counters_available&&previous&&flow.upload_bytes>=previous.up&&flow.download_bytes>=previous.down)nextRates[key]={up:(flow.upload_bytes-previous.up)/elapsed,down:(flow.download_bytes-previous.down)/elapsed}}
      connectionRates.value=nextRates
      previousConnectionCounters=Object.fromEntries(next.map(flow=>[connectionKey(flow),{up:flow.upload_bytes,down:flow.download_bytes}]))
      previousConnectionAt=now;connections.value=next;connectionInventoryError.value=false
    } else { connections.value=[];connectionRates.value={};previousConnectionAt=0;previousConnectionCounters={};connectionInventoryError.value=true }
    if (dnsResponse.ok) { dnsQueries.value = await dnsResponse.json() as DNSQuery[]; dnsInventoryError.value = false }
    else { dnsQueries.value = []; dnsInventoryError.value = true }
    if (systemResponse.ok) {
      const next = await systemResponse.json() as SystemSnapshot
      if (previousCPU) {
        const beforeTotal = Object.values(previousCPU).reduce((a,b)=>a+b,0)
        const afterTotal = Object.values(next.cpu_counters).reduce((a,b)=>a+b,0)
        const beforeIdle = (previousCPU.idle ?? 0) + (previousCPU.iowait ?? 0)
        const afterIdle = (next.cpu_counters.idle ?? 0) + (next.cpu_counters.iowait ?? 0)
        const totalDelta = afterTotal-beforeTotal
        if (totalDelta>0 && afterIdle>=beforeIdle) cpuUsage.value = Math.max(0,Math.min(100,100*(1-(afterIdle-beforeIdle)/totalDelta)))
      }
      previousCPU = next.cpu_counters
      system.value = next
      resourceHistory.value=[...resourceHistory.value,{cpu:cpuUsage.value,temperature:next.cpu_temperature_c,voltage:next.core_voltage_v}].slice(-60)
    } else system.value = null
    result.value = 'API 可访问'
  } catch (e) {
    if (e instanceof DOMException && e.name === 'AbortError') return
    error.value = e instanceof Error ? e.message : '未知错误'
    result.value = '无法连接 API'
    dashboard.value = null
    interfaces.value = []
    rates.value = {}
    system.value = null
    resourceHistory.value = []
    apClients.value = []
    connections.value = []
    dnsQueries.value = []
    dnsInventoryError.value = true
    connectionRates.value = {}
    previousConnectionAt = 0
    previousConnectionCounters = {}
    connectionInventoryError.value = true
    clientRates.value = {}
    previousClientAt = 0
    previousClientCounters = {}
    clientInventoryError.value = true
    cpuUsage.value = null
    previousCPU = undefined
    previousAt = 0
    previousCounters = {}
  }
}

function powerStatus(now: boolean | null, history: boolean | null) { if (now === null) return '固件状态不可用'; if (now) return '当前欠压告警'; if (history) return '曾发生欠压 · 当前正常'; return '固件未报告欠压' }
function powerClass(now: boolean | null) { return now === null ? 'unknown' : now ? 'hot' : 'cool' }
function temperatureClass(value: number | null) { return value === null ? 'unknown' : value >= 80 ? 'hot' : value >= 65 ? 'warm' : 'cool' }
function temperatureFill(value: number | null) { return value === null ? '0%' : `${Math.max(0, Math.min(100, value))}%` }
function connectionKey(c:Connection){return `${c.client_ip}|${c.source_port??0}|${c.destination_ip}|${c.destination_port??0}|${c.protocol}`}
function connectionRate(c:Connection,direction:'up'|'down'){if(!c.byte_counters_available)return '内核未启用计数';const r=connectionRates.value[connectionKey(c)];return r?`${bytes(r[direction])}/s`:'采样中'}
function sparkPath(values:(number|null)[]){const valid=values.map((v,i)=>({v,i})).filter((p):p is {v:number;i:number}=>p.v!==null);if(valid.length<2)return '';const min=Math.min(...valid.map(p=>p.v)),max=Math.max(...valid.map(p=>p.v)),span=max-min||1;return valid.map((p,i)=>`${i?'L':'M'} ${(p.i*300/Math.max(1,values.length-1)).toFixed(1)} ${(56-(p.v-min)*48/span).toFixed(1)}`).join(' ')}
function clientRate(mac:string,direction:'rx'|'tx'){const sample=clientRates.value[mac];return sample?`${bytes(sample[direction])}/s`:'采样中'}
function clientSignal(rssi?: number) { return rssi === undefined ? '未知' : `${Math.max(0,Math.min(100,Math.round((rssi+100)*100/70)))}%` }
function duration(seconds?: number) { if (seconds === undefined) return '—'; const h=Math.floor(seconds/3600),m=Math.floor(seconds%3600/60),s=seconds%60;return h?`${h}小时${m}分`:`${m}分${s}秒` }
function setPolicyPreview(preview:PolicyPreview){policyPreview.value=preview;policyDraft.value={ap_mode:preview.ap_mode,rules:preview.rules.map(({mac,access,block_internet,disabled})=>({mac,access,block_internet,disabled:disabled??false})),domain_mode:preview.domain_mode,domain_rules:preview.domain_rules.map(({domain,match_type,disabled})=>({domain,match_type,disabled:disabled??false}))}}
async function refreshPolicy(){policyLastAt=Date.now();try{const response=await fetch('/api/policy/preview',{cache:'no-store'});if(!response.ok)throw new Error(`HTTP ${response.status}`);setPolicyPreview(await response.json() as PolicyPreview);policyError.value=''}catch(e){policyError.value=e instanceof Error?e.message:'读取策略预览失败'}}
function addPolicyRule(){policyDraft.value?.rules.push({mac:'',access:'allow',block_internet:false,disabled:false})}
function normalizeDomain(raw:string){return raw.trim().toLowerCase().replace(/\.$/,'')}
function addObservedDomain(raw:string){if(!policyPreview.value?.editable||!policyDraft.value)return;const domain=normalizeDomain(raw);if(!domain)return;const existing=policyDraft.value.domain_rules.find(r=>r.match_type==='exact'&&normalizeDomain(r.domain)===domain);if(existing){existing.disabled=false;return}policyDraft.value.domain_rules.push({domain,match_type:'exact',disabled:false})}
function addDomainRule(){policyDraft.value?.domain_rules.push({domain:'',match_type:'exact',disabled:false})}
function domainListName(){return policyDraft.value?.domain_mode==='allowlist'?'白名单':'黑名单'}
function draftDomainDecision(domain:string,matchType:DomainPattern){const rule=policyPreview.value?.domain_rules.find(x=>x.match_type===matchType&&normalizeDomain(x.domain)===normalizeDomain(domain));if(!rule)return '保存后预览';if(rule.effect==='inactive')return '已停用';if(policyPreview.value?.domain_enforced)return rule.effect==='block_match'?'DNS 实际拦截':'DNS 实际放行';return rule.effect==='block_match'?'命中会阻断':'命中允许'}
function domainPatternPlaceholder(matchType:DomainPattern){return matchType==='wildcard'?'*.example.com':matchType==='regex'?'^ads[0-9]+\\.example\\.com$':'example.com'}
function removeDomainRule(index:number){policyDraft.value?.domain_rules.splice(index,1)}
function removePolicyRule(index:number){policyDraft.value?.rules.splice(index,1)}
async function savePolicy(){if(!policyPreview.value?.editable||!policyDraft.value||policySaving.value)return;policySaving.value=true;policyError.value='';policySaveMessage.value='';try{const response=await fetch('/api/policy',{method:'PUT',headers:{'Content-Type':'application/json'},body:JSON.stringify(policyDraft.value)});if(!response.ok)throw new Error(`HTTP ${response.status}`);setPolicyPreview(await response.json() as PolicyPreview);policySaveMessage.value=policyPreview.value?.mac_enforced&&policyPreview.value?.domain_enforced?'策略已保存；hostapd MAC 准入和 AP DNS 域名规则已更新，WAN 规则仍为 dry-run。':policyPreview.value?.mac_enforced?'策略已保存并同步到 hostapd ACL；WAN 规则仍为 dry-run。':policyPreview.value?.domain_enforced?'策略已保存并应用于 AP DNS；MAC/WAN 规则仍为 dry-run。':'策略文件已保存；当前仅更新 dry-run 预览。'}catch(e){policyError.value=e instanceof Error?e.message:'保存失败'}finally{policySaving.value=false}}
function clientPolicy(mac:string){const rule=policyPreview.value?.rules.find(r=>r.mac.toLowerCase()===mac.toLowerCase());const associated=rule?.decision.association_allowed??(policyPreview.value?.ap_mode!=='allowlist');const internet=rule?.decision.internet_allowed??associated;const prefix=policyPreview.value?.mac_enforced?'已':'模拟';return {association:`${prefix}${associated?'允许':'拒绝'}`,internet:`模拟${internet?'允许':'阻断'}`}}
function draftDecision(mac:string,kind:'association'|'internet'){const decision=policyPreview.value?.rules.find(x=>x.mac.toLowerCase()===mac.toLowerCase())?.decision;if(!decision)return '保存后预览';const allowed=kind==='association'?decision.association_allowed:decision.internet_allowed;const prefix=kind==='association'&&policyPreview.value?.mac_enforced?'已':'模拟';return `${prefix}${allowed?'允许':'阻断'}`}
async function refreshHistory(){
  if(dashboard.value?.capabilities.history!=='available')return
  try{const response=await fetch(`/api/history?range=${historyRange.value}`,{cache:'no-store'});if(!response.ok)throw new Error(`HTTP ${response.status}`);historySamples.value=await response.json() as MetricSample[];historyError.value='';historyLastAt=Date.now()}catch(e){historyError.value=e instanceof Error?e.message:'读取历史失败';historyLastAt=Date.now()}
}
function percent(used: number, total: number) { return total > 0 ? `${(100 * used / total).toFixed(1)}%` : '—' }
function rate(name: string, direction: 'rx' | 'tx') { const sample = rates.value[name]; return sample ? `${bytes(sample[direction])}/s` : '采样中' }
function bytes(value: number) { const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB']; let size = value; let unit = 0; while (size >= 1024 && unit < units.length - 1) { size /= 1024; unit++ } return `${size.toFixed(unit ? 1 : 0)} ${units[unit]}` }

onMounted(() => {
  void refresh()
  events = new EventSource('/api/events')
  events.addEventListener('health', () => { connected.value = true })
  events.onerror = () => { connected.value = false }
  poller = setInterval(() => { void refresh() }, 5000)
  historyPoller = setInterval(() => { void refreshHistory() }, 30000)
})
onUnmounted(() => { controller?.abort(); events?.close(); if (poller) clearInterval(poller); if(historyPoller)clearInterval(historyPoller) })
</script>

<template>
  <main>
    <header><div><p class="eyebrow">LINUX GATEWAY CONTROL PLANE</p><h1>PiNet</h1></div><span class="badge" :class="connected ? 'online' : 'offline'">{{ connected ? 'API 在线' : '等待连接' }}</span></header>
    <section class="notice"><strong>开发预览</strong><span>仅展示已启用的只读遥测；其余采集与所有网关控制功能尚未实现。</span></section>
    <section class="panel">
      <div class="panel-title"><div><h2>系统概览</h2><p>{{ result }}<template v-if="error"> · {{ error }}</template></p></div><button @click="refresh">刷新状态</button></div>
      <div v-if="dashboard" class="capabilities">
        <article v-for="(state, name) in dashboard.capabilities" :key="name"><span>{{ labels[name] ?? name }}</span><strong>{{ stateLabel(state) }}</strong></article>
      </div>
      <p v-if="dashboard" class="footnote">{{ dashboard.message }}</p><p v-if="policyError && !policyPreview" class="footnote">AP 策略预览不可用：{{ policyError }}</p>
    </section>
    <section v-if="policyPreview && policyDraft" class="panel policy-panel"><div class="panel-title"><div><h2>AP 客户端接入策略</h2><p>当前模式：{{ policyDraft.ap_mode === 'allowlist' ? 'AP 白名单（未列出设备不能关联）' : '开放（未列出默认允许）' }} · {{ policyPreview.mac_enforced && policyPreview.domain_enforced ? 'hostapd MAC 准入与 DNS 域名拦截已启用；WAN 仍为 dry-run' : policyPreview.mac_enforced ? 'hostapd MAC 准入已启用；WAN 仍为 dry-run' : policyPreview.domain_enforced ? 'DNS 域名拦截已启用；MAC/WAN 仍为 dry-run' : policyPreview.enforcement }}</p></div><span class="client-count">{{ policyDraft.rules.length }} 条规则</span></div><p class="footnote">{{ policyPreview.domain_enforced ? '域名规则已通过 AP DNS 解析实际拦截。' : '域名规则当前仍是预览，需启动 DNS enforcement 才会拦截。' }} {{ policyPreview.mac_enforced ? 'MAC 接入由 hostapd ACL 实际执行。' : 'MAC 接入策略仍是 dry-run。' }} WAN 阻断/Internet 访问白名单尚未接入，当前仅为 dry-run。此处 AP 模式只控制能否关联，不控制 Internet 访问。DoH/DoT、直接访问 IP、已有 DNS/连接缓存可能绕过或延迟域名拦截；随机 MAC 可能绕过 MAC 规则。</p><p v-if="!policyPreview.editable" class="footnote">出于安全考虑，网页编辑仅允许 loopback 本机访问；请在 PiNet 主机本地打开，或使用 SSH 本地端口转发。</p><div class="policy-toolbar"><div class="policy-mode-control"><span>AP 客户端模式</span><div class="policy-mode-toggle" role="group" aria-label="AP 客户端白名单或黑名单模式"><button type="button" :class="{active:policyDraft.ap_mode==='allowlist'}" :aria-pressed="policyDraft.ap_mode==='allowlist'" :disabled="!policyPreview.editable" @click="policyDraft.ap_mode='allowlist'">AP 白名单 · 未列出不可关联</button><button type="button" :class="{active:policyDraft.ap_mode==='open'}" :aria-pressed="policyDraft.ap_mode==='open'" :disabled="!policyPreview.editable" @click="policyDraft.ap_mode='open'">开放接入 · 所有设备可关联</button></div></div><button @click="addPolicyRule" :disabled="!policyPreview.editable">添加 MAC 规则</button><button @click="savePolicy" :disabled="!policyPreview.editable || policySaving">{{ policySaving ? '保存中…' : '保存策略' }}</button></div><p v-if="policyError" class="footnote">策略操作失败：{{ policyError }}</p><p v-if="policySaveMessage" class="footnote">{{ policySaveMessage }}</p><div class="policy-subsection"><div class="policy-toolbar"><label>网站域名模式<select v-model="policyDraft.domain_mode" :disabled="!policyPreview.editable"><option value="blacklist">黑名单（仅封锁列出域名）</option><option value="allowlist">白名单（仅允许列出域名）</option></select></label><button @click="addDomainRule" :disabled="!policyPreview.editable">添加域名</button></div><p class="footnote">域名名单对所有 AP 客户端共享；按 DNS 查询名实际匹配，不是完整 URL；支持域名、通配符和 Go RE2 正则。DoH/DoT、直接 IP 和客户端缓存可能绕过/延迟拦截；HTTPS 路径与查询参数不可见。allowlist 空表会拒绝所有 DNS 名称，请谨慎切换。</p><div v-if="policyDraft.domain_rules.length" class="table-wrap"><table><thead><tr><th>匹配类型</th><th>域名模式</th><th>规则停用</th><th>匹配效果</th><th></th></tr></thead><tbody><tr v-for="(rule,index) in policyDraft.domain_rules" :key="`domain-${index}-${rule.domain}`"><td><select v-model="rule.match_type" :disabled="!policyPreview.editable"><option value="exact">精确域名（仅本域）</option><option value="wildcard">通配符</option><option value="regex">正则表达式</option></select></td><td><input v-model.trim="rule.domain" class="policy-input domain-input" :placeholder="domainPatternPlaceholder(rule.match_type)" :disabled="!policyPreview.editable"></td><td><input v-model="rule.disabled" type="checkbox" :disabled="!policyPreview.editable"></td><td>{{ draftDomainDecision(rule.domain,rule.match_type) }}</td><td><button @click="removeDomainRule(index)" :disabled="!policyPreview.editable">删除</button></td></tr></tbody></table></div><p v-else class="footnote">暂无网站域名规则。</p></div><div class="policy-subsection"><h3>AP 客户端 MAC 规则</h3><div v-if="policyDraft.rules.length" class="table-wrap"><table><thead><tr><th>MAC</th><th>接入规则</th><th>阻断 WAN</th><th>规则停用</th><th>AP 准入</th><th>WAN 模拟</th><th></th></tr></thead><tbody><tr v-for="(rule,index) in policyDraft.rules" :key="`${index}-${rule.mac}`"><td><input v-model.trim="rule.mac" class="policy-input mac-input" placeholder="02:11:22:33:44:55" :disabled="!policyPreview.editable"></td><td><select v-model="rule.access" :disabled="!policyPreview.editable"><option value="allow">允许接入</option><option value="deny">拒绝接入</option><option value="default">默认</option></select></td><td><input v-model="rule.block_internet" type="checkbox" :disabled="!policyPreview.editable"></td><td><input v-model="rule.disabled" type="checkbox" :disabled="!policyPreview.editable"></td><td>{{ draftDecision(rule.mac,'association') }}</td><td>{{ draftDecision(rule.mac,'internet') }}</td><td><button @click="removePolicyRule(index)" :disabled="!policyPreview.editable">删除</button></td></tr></tbody></table></div><p v-else class="footnote">没有单独客户端规则。</p></div></section>
    <section v-if="dashboard?.capabilities.history === 'available'" class="panel history-panel">
      <div class="panel-title"><div><h2>持久化资源历史</h2><p>SQLite 本地采样 · 每分钟 · 最长保留 30 天</p></div><select v-model="historyRange" @change="refreshHistory"><option value="1h">最近 1 小时</option><option value="24h">最近 24 小时</option><option value="7d">最近 7 天</option></select></div>
      <p v-if="historyError" class="footnote">历史数据暂不可用：{{ historyError }}</p><p v-else-if="!historySamples.length" class="footnote">历史样本正在积累中；CPU 使用率需至少两个采样点。</p>
      <div v-else class="trend-grid"><article><span>CPU 使用率 · {{ historyRange }}</span><svg viewBox="0 0 300 60"><path d="M0 56H300"/><path class="trend-line cpu-line" :d="sparkPath(historySamples.map(x=>x.cpu_usage_percent ?? null))"/></svg></article><article><span>CPU 温度 · {{ historyRange }}</span><svg viewBox="0 0 300 60"><path d="M0 56H300"/><path class="trend-line temp-line" :d="sparkPath(historySamples.map(x=>x.cpu_temperature_c ?? null))"/></svg></article><article><span>核心电压 · {{ historyRange }}</span><svg viewBox="0 0 300 60"><path d="M0 56H300"/><path class="trend-line volt-line" :d="sparkPath(historySamples.map(x=>x.core_voltage_v ?? null))"/></svg></article><article><span>内存使用率 · {{ historyRange }}</span><svg viewBox="0 0 300 60"><path d="M0 56H300"/><path class="trend-line cpu-line" :d="sparkPath(historySamples.map(x=>x.memory_total_bytes ? 100*(x.memory_total_bytes-x.memory_available_bytes)/x.memory_total_bytes : null))"/></svg></article></div>
    </section>
    <section v-if="system" class="panel system-panel">
      <div class="panel-title"><div><h2>主机资源（只读）</h2><p>{{ system.hostname }} · {{ system.os }}/{{ system.architecture }} · {{ system.cpus }} CPU</p></div></div>
      <div class="sensor-grid">
        <article class="sensor-card"><div class="sensor-icon cpu-icon"><svg viewBox="0 0 24 24" aria-hidden="true"><rect x="6" y="6" width="12" height="12" rx="2"/><path d="M9 1v3m6-3v3M9 20v3m6-3v3M1 9h3m-3 6h3m16-6h3m-3 6h3M9 9h6v6H9z"/></svg></div><div class="sensor-copy"><span>CPU 使用率</span><strong>{{ cpuUsage === null ? '采样中' : `${cpuUsage.toFixed(1)}%` }}</strong></div><div class="meter"><i :style="{width: `${cpuUsage ?? 0}%`}"></i></div></article>
        <article class="sensor-card" :class="temperatureClass(system.cpu_temperature_c)"><div class="sensor-icon thermo-icon"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M14 14.76V5a3 3 0 0 0-6 0v9.76a5 5 0 1 0 6 0Z"/><path d="M11 11v7"/></svg></div><div class="sensor-copy"><span>CPU 温度</span><strong>{{ system.cpu_temperature_c === null ? '传感器不可用' : `${system.cpu_temperature_c.toFixed(1)} °C` }}</strong></div><div class="meter"><i :style="{width: temperatureFill(system.cpu_temperature_c)}"></i></div></article>
        <article class="sensor-card voltage-card"><div class="sensor-icon bolt-icon"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M13 2 4 14h7l-1 8 10-13h-7l1-7Z"/></svg></div><div class="sensor-copy"><span>CPU 核心电压</span><strong>{{ system.core_voltage_v === null ? '固件读数不可用' : `${system.core_voltage_v.toFixed(3)} V` }}</strong></div><small class="live-tag">{{ system.core_voltage_v === null ? 'UNAVAILABLE' : 'LIVE · 5s' }}</small></article>
        <article class="sensor-card supply-card" :class="powerClass(system.under_voltage_now)"><div class="sensor-icon supply-icon"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M7 7V3m10 4V3M6 7h12v13H6zM10 11h4m-2-2v4"/></svg></div><div class="sensor-copy"><span>电源输入 · 标称</span><strong>{{ system.power_voltage_nominal_v === null ? '无标称数据' : `${system.power_voltage_nominal_v.toFixed(3)} V` }}</strong><small>非实时电压测量</small></div><div class="supply-status">{{ powerStatus(system.under_voltage_now, system.under_voltage_occurred) }}</div></article>
      </div>
      <div class="trend-grid"><article><span>CPU · 最近 5 分钟</span><svg viewBox="0 0 300 60" role="img" aria-label="CPU 历史趋势"><path d="M0 56H300"/><path class="trend-line cpu-line" :d="sparkPath(resourceHistory.map(x=>x.cpu))"/></svg></article><article><span>温度 · 最近 5 分钟</span><svg viewBox="0 0 300 60" role="img" aria-label="CPU 温度历史趋势"><path d="M0 56H300"/><path class="trend-line temp-line" :d="sparkPath(resourceHistory.map(x=>x.temperature))"/></svg></article><article><span>核心电压 · 最近 5 分钟</span><svg viewBox="0 0 300 60" role="img" aria-label="核心电压历史趋势"><path d="M0 56H300"/><path class="trend-line volt-line" :d="sparkPath(resourceHistory.map(x=>x.voltage))"/></svg></article></div>
      <div class="capabilities"><article><span>内存已用</span><strong>{{ bytes(system.memory_total_bytes-system.memory_available_bytes) }} / {{ bytes(system.memory_total_bytes) }} · {{ percent(system.memory_total_bytes-system.memory_available_bytes,system.memory_total_bytes) }}</strong></article><article><span>根分区已用</span><strong>{{ bytes(system.disk_total_bytes-system.disk_available_bytes) }} / {{ bytes(system.disk_total_bytes) }} · {{ percent(system.disk_total_bytes-system.disk_available_bytes,system.disk_total_bytes) }}</strong></article></div>
    </section>
    <section v-if="dashboard?.capabilities.dns === 'available'" class="panel dns-panel">
      <div class="panel-title"><div><h2>DNS 查询（只读元数据）</h2><p>仅捕获指定接口上的明文 UDP/53 查询/响应元数据；不保存包体或答案内容，DoH/DoT 不可见。</p></div><span class="client-count">{{ dnsQueries.length }} 条</span></div>
      <p v-if="dnsInventoryError" class="footnote">DNS 抓取不可用；请检查接口、CAP_NET_RAW 权限和内核支持。</p>
      <p v-else-if="!dnsQueries.length" class="footnote">环形缓存中暂无 DNS 查询。</p>
      <div v-else class="table-wrap connection-table"><table><thead><tr><th>时间</th><th>客户端 IP</th><th>域名</th><th>类型</th><th>DNS 服务器</th><th>响应</th><th>耗时</th><th>答案数</th></tr></thead><tbody><tr v-for="(query,index) in [...dnsQueries].reverse()" :key="`${query.timestamp}-${index}`"><td>{{ new Date(query.timestamp).toLocaleTimeString() }}</td><td>{{ query.client_ip }}</td><td><code>{{ query.domain }}</code><button v-if="query.domain" class="inline-action" @click="addObservedDomain(query.domain)" :disabled="!policyPreview?.editable">加入{{ domainListName() }}</button></td><td>{{ query.type }}</td><td>{{ query.resolver_ip }}</td><td>{{ query.response_code || '等待响应' }}</td><td>{{ query.latency_ms === undefined ? '—' : `${query.latency_ms.toFixed(1)} ms` }}</td><td>{{ query.answer_count ?? '—' }}</td></tr></tbody></table></div>
    </section>
    <TLSAudit />
    <HTTPAudit />
    <MediaExperiment />
    <section v-if="dashboard?.capabilities.connections === 'available'" class="panel connections-panel">
      <div class="panel-title"><div><h2>AP 客户端连接（只读）</h2><p>来自内核 conntrack；仅按当前在线客户端 IPv4/IPv6 地址匹配原始源地址。需显式启用 -conntrack-accounting 才有逐连接 IP 层字节/包计数（含头部及重传，不等同文件有效载荷）；域名是同客户端 DNS A/AAAA 短时推断，不是 SNI/应用层实测。</p></div><span class="client-count">{{ connections.length }} 条</span></div>
      <p v-if="connectionInventoryError" class="footnote">conntrack 当前不可用（权限或内核支持）。</p>
      <p v-else-if="!connections.length" class="footnote">当前没有匹配到在线 AP 客户端连接。</p>
      <div v-else class="table-wrap connection-table"><table><thead><tr><th>客户端</th><th>目标 IP/端口</th><th>DNS 域名关联</th><th>协议</th><th>状态</th><th>上行累计</th><th>下行累计</th><th>上/下行包数</th><th>上行速率</th><th>下行速率</th><th>NAT</th></tr></thead><tbody><tr v-for="(connection,index) in connections" :key="`${connection.client_ip}-${connection.source_port}-${connection.destination_ip}-${connection.destination_port}-${connection.protocol}-${index}`"><td>{{ connection.client_ip }}<template v-if="connection.source_port">:{{ connection.source_port }}</template></td><td>{{ connection.destination_ip }}<template v-if="connection.destination_port">:{{ connection.destination_port }}</template></td><td>{{ connection.domain ? `${connection.domain} · DNS 推断` : '—' }}<button v-if="connection.domain" class="inline-action" @click="addObservedDomain(connection.domain)" :disabled="!policyPreview?.editable">加入{{ domainListName() }}</button></td><td>{{ connection.protocol }}</td><td>{{ connection.state }}</td><td>{{ connection.byte_counters_available ? bytes(connection.upload_bytes) : '内核未启用计数' }}</td><td>{{ connection.byte_counters_available ? bytes(connection.download_bytes) : '内核未启用计数' }}</td><td>{{ connection.byte_counters_available ? `${connection.upload_packets}/${connection.download_packets}` : '—' }}</td><td>{{ connectionRate(connection,'up') }}</td><td>{{ connectionRate(connection,'down') }}</td><td>{{ connection.nat ? '是' : '否' }}</td></tr></tbody></table></div>
    </section>
    <section v-if="dashboard?.capabilities.clients === 'available'" class="panel clients-panel">
      <div class="panel-title"><div><h2>AP 在线客户端</h2><p>在线状态/MAC/RSSI 来自 hostapd；IPv4/主机名按活动 DHCP 租约 MAC 关联，IPv6 按 AP 接口 NDP 邻居 MAC 尽力关联。</p></div><span class="client-count">{{ apClients.length }} 台</span></div>
      <p v-if="clientInventoryError" class="footnote">AP 客户端数据暂不可用。</p>
      <p v-else-if="!apClients.length" class="footnote">当前没有关联客户端。</p>
      <div v-else class="table-wrap"><table><thead><tr><th>设备</th><th>MAC</th><th>IPv4</th><th>IPv6</th><th>AP 准入策略</th><th>WAN（模拟）</th><th>信号</th><th>在线时长</th><th>客户端上行累计</th><th>客户端下行累计</th><th>上行速率</th><th>下行速率</th></tr></thead><tbody><tr v-for="client in apClients" :key="client.mac"><td>{{ client.hostname || '—' }}</td><td><code>{{ client.mac }}</code></td><td>{{ client.ipv4 || '—' }}</td><td>{{ client.ipv6?.join(' · ') || (client.ipv6_status === 'unavailable' ? 'NDP 不可用' : client.ipv6_status === 'no_neighbor_entry' ? '无邻居条目' : client.ipv6_status === 'not_configured' ? '未配置' : '—') }}</td><td>{{ policyPreview ? clientPolicy(client.mac).association : '未配置' }}</td><td>{{ policyPreview ? clientPolicy(client.mac).internet : '未配置' }}</td><td><div class="signal-cell"><span>{{ client.rssi_dbm === undefined ? '—' : `${client.rssi_dbm} dBm` }}</span><i><b :style="{width: clientSignal(client.rssi_dbm)}"></b></i></div></td><td>{{ duration(client.connected_seconds) }}</td><td>{{ client.rx_bytes === undefined ? '—' : bytes(client.rx_bytes) }}</td><td>{{ client.tx_bytes === undefined ? '—' : bytes(client.tx_bytes) }}</td><td>{{ clientRate(client.mac,'rx') }}</td><td>{{ clientRate(client.mac,'tx') }}</td></tr></tbody></table></div>
    </section>
    <section v-if="interfaces.length" class="panel interfaces">
      <div class="panel-title"><div><h2>网络接口（只读）</h2><p>来自本机 Linux 接口和内核字节计数器</p></div></div>
      <div class="table-wrap"><table><thead><tr><th>接口</th><th>状态</th><th>地址</th><th>接收累计</th><th>发送累计</th><th>接收速率</th><th>发送速率</th></tr></thead><tbody>
        <tr v-for="item in interfaces" :key="item.index"><td><code>{{ item.name }}</code></td><td>{{ item.up ? 'UP' : 'DOWN' }}</td><td>{{ item.addresses?.join(' · ') || '—' }}</td><td>{{ bytes(item.rx_bytes) }}</td><td>{{ bytes(item.tx_bytes) }}</td><td>{{ rate(item.name, 'rx') }}</td><td>{{ rate(item.name, 'tx') }}</td></tr>
      </tbody></table></div>
    </section>
    <footer>PiNet · 本机开发模式 · 未授权用于生产网络</footer>
  </main>
</template>

<style>
:root{font-family:Inter,"Noto Sans SC",system-ui,sans-serif;color:#e6edf7;background:#0b1020;font-synthesis:none;text-rendering:optimizeLegibility}*{box-sizing:border-box}body{margin:0}main{max-width:1040px;margin:0 auto;padding:48px 24px}header,.panel-title{display:flex;align-items:center;justify-content:space-between;gap:20px}.panel-title select,.policy-toolbar select,.policy-input{color:#dce6f6;background:#1a2740;border:1px solid #34415c;border-radius:7px;padding:8px 12px}.policy-toolbar{display:flex;align-items:end;gap:12px;flex-wrap:wrap;margin-top:16px}.policy-toolbar label{display:flex;flex-direction:column;gap:6px;color:#9cabc3;font-size:12px}.policy-mode-control{display:flex;flex-direction:column;gap:6px;color:#9cabc3;font-size:12px}.policy-mode-toggle{display:flex;gap:0}.policy-mode-toggle button:first-child{border-radius:7px 0 0 7px}.policy-mode-toggle button:last-child{border-radius:0 7px 7px 0}.policy-mode-toggle button.active{background:#264e78;border-color:#71a5dc;color:#fff}.policy-mode-toggle button:not(:first-child){margin-left:-1px}.mac-input{min-width:160px}.domain-input{min-width:220px}.inline-action{display:inline-block;margin-left:8px;color:#8ed4bb;background:#15263a;border:1px solid #34415c;border-radius:5px;padding:4px 7px;font-size:11px;cursor:pointer}.inline-action:disabled{opacity:.45;cursor:not-allowed}.policy-subsection{margin-top:22px}.policy-subsection h3{font-size:14px;color:#aebbd0;font-weight:500}.policy-toolbar button,.policy-panel td button{color:#dce6f6;background:#1a2740;border:1px solid #34415c;border-radius:7px;padding:8px 12px;cursor:pointer}.policy-toolbar button:disabled,.policy-panel button:disabled{opacity:.45;cursor:not-allowed}h1{font-size:34px;letter-spacing:-1px;margin:4px 0 28px}.eyebrow{font-size:11px;letter-spacing:2px;color:#8092b4;margin:0}.badge{border:1px solid #34415c;border-radius:20px;padding:7px 12px;font-size:13px}.online{color:#66dbab}.offline{color:#a5b1c7}.notice,.panel{border:1px solid #222d43;background:#11192a;border-radius:12px;padding:20px 22px}.notice{display:flex;gap:14px;color:#aebbd0;margin-bottom:24px;font-size:14px}.notice strong{color:#f0c879;white-space:nowrap}.panel-title h2{font-size:18px;margin:0 0 6px}.panel-title p,.footnote{font-size:13px;color:#8493ad;margin:0}.panel-title button{color:#dce6f6;background:#1a2740;border:1px solid #34415c;border-radius:7px;padding:8px 13px;cursor:pointer}.capabilities{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:12px;margin-top:22px}.capabilities article{padding:15px;border:1px solid #25314a;border-radius:8px;display:flex;flex-direction:column;gap:10px}.capabilities article span{font-size:13px;color:#9cabc3}.capabilities article strong{font-size:14px;color:#f0c879}.footnote{margin-top:18px}footer{font-size:12px;color:#64738d;text-align:center;margin-top:30px}.sensor-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:12px;margin-top:22px}.sensor-card{position:relative;min-height:126px;padding:16px;border:1px solid #25314a;border-radius:9px;display:grid;grid-template-columns:40px 1fr;grid-template-rows:auto 6px;gap:12px;background:#0f1727}.sensor-icon{width:38px;height:38px;border-radius:10px;display:grid;place-items:center;background:#1b2940;color:#91b9ff}.sensor-icon svg{width:22px;height:22px;fill:none;stroke:currentColor;stroke-width:1.7;stroke-linecap:round;stroke-linejoin:round}.sensor-copy{display:flex;flex-direction:column;gap:6px}.sensor-copy span{font-size:12px;color:#9cabc3}.sensor-copy strong{font-size:19px;color:#eaf0fa}.meter{grid-column:1/3;height:5px;background:#25314a;border-radius:5px;overflow:hidden}.meter i{display:block;height:100%;background:#78aaff;border-radius:5px;transition:width .8s ease}.sensor-card.cool .thermo-icon{color:#67d6b1;background:#12352f}.sensor-card.warm .thermo-icon{color:#f0c879;background:#3b3020}.sensor-card.hot .thermo-icon{color:#ff7777;background:#3e222b}.sensor-card.warm .meter i{background:#f0c879}.sensor-card.hot .meter i{background:#ff6879}.bolt-icon{color:#f0c879;background:#3b3020}.voltage-card{grid-template-rows:auto 6px}.supply-icon{color:#83bbff;background:#1b2940}.supply-card.cool .supply-icon{color:#67d6b1;background:#12352f}.supply-card.hot .supply-icon{color:#ff7777;background:#3e222b}.supply-card.unknown .supply-icon{color:#9cabc3}.sensor-copy small{font-size:10px;color:#7585a0}.supply-status{grid-column:1/3;font-size:11px;color:#8fa2bf}.supply-card.hot .supply-status{color:#ff7777}.supply-card.cool .supply-status{color:#67d6b1}.live-tag{position:absolute;right:14px;bottom:12px;font-size:9px;letter-spacing:1px;color:#74d8ad}.live-tag:before{content:"";display:inline-block;width:6px;height:6px;margin-right:5px;border-radius:50%;background:#63d6a4;animation:pulse 1.6s infinite}@keyframes pulse{50%{opacity:.3;box-shadow:0 0 0 5px #63d6a422}}.interfaces,.clients-panel,.connections-panel,.dns-panel,.policy-panel{margin-top:22px}.connection-table{max-height:480px;overflow:auto}.client-count{color:#8ed4bb;font-size:13px}.signal-cell{display:flex;align-items:center;gap:8px}.signal-cell i{display:inline-block;width:54px;height:5px;background:#25314a;border-radius:5px;overflow:hidden}.signal-cell b{display:block;height:100%;background:#67d6b1}.signal-cell span{min-width:55px}.trend-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:12px;margin-top:20px}.trend-grid article{border:1px solid #25314a;border-radius:8px;padding:12px;background:#0f1727}.trend-grid article>span{color:#9cabc3;font-size:12px}.trend-grid svg{display:block;width:100%;height:56px;margin-top:8px;overflow:visible}.trend-grid svg>path:first-child{fill:none;stroke:#2b3851;stroke-width:1}.trend-line{fill:none;stroke-width:2.5;stroke-linecap:round;stroke-linejoin:round}.cpu-line{stroke:#78aaff}.temp-line{stroke:#f0a565}.volt-line{stroke:#c2a1ff}.table-wrap{overflow-x:auto;margin-top:14px}table{width:100%;border-collapse:collapse;font-size:13px}th,td{text-align:left;padding:11px 10px;border-bottom:1px solid #25314a;white-space:nowrap}th{color:#8292ad;font-weight:500}td{color:#d0daea}code{color:#8ed4bb}@media(max-width:600px){main{padding:28px 16px}.notice{flex-direction:column;gap:6px}}
</style>
