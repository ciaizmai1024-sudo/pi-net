# HTTP Audit V0.4 — Phase 3 集成与隔离实测

日期：2026-12-11（开发机 UTC 时间戳，见日志）。分支 `master`，本文对应 Phase 3（阶段 A/B/C/D）完成后的状态。

## 1. 目标与边界

目标：把已经单测通过的 TCP 双工重组、HTTP/1.x 交易解析接入真实抓包与真实 SQLite 存储，形成可查询、可统计、可证明“不伪造”的被动观察链路：

```
AF_PACKET → 以太网/VLAN/IPv4-IPv6/TCP 解析 → TCP 流表（握手可见性）
  → 滑动窗口重组（乱序/重传/冲突/回绕） → HTTP/1.x 交易解析（Keep-Alive、
  HEAD、Range/206、304、chunked、截断） → 事件脱敏 → 有界异步队列
  → SQLite V4 → HTTP API → 前端面板
```

边界（保持不变的约束）：

- 只观察明文 HTTP/1.x；TLS/QUIC 载荷不解密、不 MITM。
- 不存 URL 原文、Cookie、Authorization、请求/响应正文、ETag 原文；查询参数不落库。
- 不部署生产、不改 DNS/防火墙/连接跟踪/AP/Hysteria2/Tailscale/FRP/TLS 审计服务。
- Web/API 仍只绑定 127.0.0.1，无用户认证；回环限制不等于认证。

## 2. 代码位置

| 组件 | 文件 | 说明 |
| --- | --- | --- |
| TCP 重组（含历史窗口） | `internal/telemetry/tcp_stream.go` | 滑动窗口、乱序、重传分类（duplicate / conflict / unverifiable）、序号回绕、FIN/RST |
| 双工流表 | `internal/telemetry/tcp_duplex.go` | 握手必须可见（SYN+SYN-ACK）才建立流；`ErrTCPHandshake`、`ErrTCPTrailingAck`；流数上限、空闲超时、缓冲上限 |
| HTTP 交易解析 | `internal/telemetry/http_stream.go` | Keep-Alive 多请求、HEAD 无正文、Range/206 关联、304、chunked、100-continue、101/1xx 拒绝 |
| 帧解析 | `adapters/linux/http_frame.go` | Ethernet II（≤2 层 VLAN）、IPv4/IPv6、TCP；拒绝分片/组播/零端口；按 IP+MAC 判定方向 |
| 采集器 | `adapters/linux/http_capture.go` | 独立 AF_PACKET socket；TLS/非 HTTP 包只计数不解析；乱序聚合、丢包统计 |
| 事件脱敏 | `internal/telemetry/http_event.go` | `HTTPAuditEventFrom()`：目标 HMAC、path_class 后缀提示、字段清洗 |
| 异步写入 | `internal/telemetry/http_writer.go` | 有界通道、批量（1–512）、单次写入协程、丢弃/错误计数、P50/P95/P99 写延迟 |
| 密钥 | `internal/config/http_key.go` | 0700 目录 + 32–512 字节，无默认回退、不打印 |
| SQLite V4 | `adapters/sqlite/settings.go`、`adapters/sqlite/http_events.go` | `http_events` 表 + 三个索引；批量插入与保留期清理；状态计数 |
| API | `internal/api/http_audit.go` | `/api/http/flows`（分页、host/client/method/status/path_class/range/时间过滤）、`/api/http/stats`（真实采集器状态）；仅回环 |
| 前端 | `frontend/src/HTTPAudit.vue` | 真实采集状态、TCP 重传分类、队列/丢包/SQLite 失败、过滤条件、`unavailable` 标注 |

## 3. 诚实性规则（已在实现与测试中固定）

- 未观察到握手的数据包不猜测流方向：计入 `direction_uncertain`，尾部空 ACK 计入 `trailing_acks_untracked`，不进入解析器。
- 重传分三段计数：`tcp_duplicate_retransmissions`（与已消费字节完全一致）、`tcp_overlap_conflicts`（同序号不同内容，拒绝并关闭流）、`tcp_unverifiable_retransmissions`（落在观察缺口之前，无法判定）。
- 交易完整性三态：`paired` / `request_only` / `incomplete`；内核丢包（`packet_dropped`）与 `errors` 计入事件说明，缺失字段写 `null` 并在前端显示 `unavailable`，不写 0。
- `declared_content_length` 是响应声明长度；`actual_tcp_payload_bytes_observed` 含 HTTP 头与 chunk 框架字节，不等于文件大小。
- ETag 只存 HMAC-SHA256；`path_class` 只是后缀提示，不代表内容类型或业务角色。

## 4. 隔离测试环境

入口：`scripts/test-http-audit-isolated.sh` → 临时 Docker 容器（`--privileged --network bridge`）→ `unshare -m -n`（独立挂载+网络命名空间）→ `tests/integration/http-audit-e2e.sh`。

- 主机侧 `10.77.0.1`（veth `hg0`，采集点），命名空间内客户端 `10.77.0.2`（`hc0`，MAC `02:00:00:00:00:02`）。
- IPv6：`2001:db8:77::1/64` 与 `2001:db8:77::2/64`（同一 veth 对，验证双栈路径）。
- 数据源全部合成：`http-audit-app.py` 提供 GET/HEAD/POST、100 次 Keep-Alive、20 并发、音乐 CDN（`iot102.music.126.net`，`Range: bytes=0-` → 206 `audio/mpeg`，声明 `Content-Length: 9736403`、`Cache-Control: max-age=31536000`、`Age: 1`、`ETag: "test-etag"`）、304、chunked、分段、截断、RST。
- 网络损伤用 `netem`（作用于命名空间内 `hc0` 出口，采集点之后可见）：
  - `loss 5% duplicate 5%`（8 KiB POST 正文）
  - `delay 5ms 10ms loss 3% duplicate 3% reorder 40%`（16 KiB POST 正文，保证单笔请求跨多个 TCP 段）
- 全部资源路径在容器 `tmpfs`，测试后销毁；不接触生产数据库与服务。

## 5. 实测结果（真实执行，非单元替身）

命令：`PINET_BIN=/tmp/pinet-e2e scripts/test-http-audit-isolated.sh`（开发机 x86_64，容器内 Alpine，内核 `6.12`）。完整输出见 `docs/http-audit-v04-e2e-log.txt`（41 条 `PASS`，退出码 0）。

| 场景 | 结果 |
| --- | --- |
| HMAC 密钥权限（0644 目录/密钥） | `PASS_KEY_PERMISSIONS`：拒绝启动并报 `0700` |
| 中途接入（握手已发生后才启动采集） | 解析 0 条、持久化 0 条，`direction_uncertain=3`、`trailing_acks=5`（不猜测、不伪造） |
| IPv4 全场景（basic/HEAD/100×Keep-Alive/20 并发/CDN Range/304/chunked/分段/截断/RST） | `HTTP_AUDIT_VERIFY_PASS v4`，持久化 129 条 |
| IPv6（3×GET + POST → 204） | `HTTP_AUDIT_VERIFY_PASS v6`，持久化 4 条，同一 flow |
| CDN Range | 2 条同连接交易，`status=206`、`audio/mpeg`、`Content-Range bytes 0-9736402/9736403`、声明 9736403、观测 TCP payload ≥ 声明、`Cache-Control/Age` 正确、ETag 仅 HMAC、`test-etag` 不在库中 |
| 正文/参数/ETag 原文不外泄 | 库文件二进制扫描：`SECRET-QUERY/SECRET-HEAD/SECRET-CDN/SECRET-V6/payload-secret/test-etag/hello world/trailer-secret` 全部不存在 |
| netem 丢包+复制段（8 KiB 多段 POST） | 20 条交易（与请求数相同，无重复 `(flow_id,target_hmac)`）、`retrans=5 dup=1 unverifiable=4 out_of_order=2 conflicts=0 kernel_dropped=0 errors=0` |
| netem 抖动+乱序 40%（16 KiB POST） | 11 条交易（其余客户端在损伤下未完成，按未完成记录而非猜测）、`out_of_order=4 retrans=4 unverifiable=4 conflicts=0`、无重复交易 |
| 流表上限（max-flows=2，20 并发 Keep-Alive） | `flow_limit_rejections=19`，内存不随之增长 |
| 队列容量=1、batch=2 | `queue_dropped=14`、`persisted=112`：丢弃只影响持久化，采集与 API 不中断 |
| SIGKILL 异常退出 | SQLite `integrity_check=ok`、126 行可读 |
| 数据库写满（256 KiB tmpfs） | `sqlite_write_errors=94`、`collector_running=true`、`/api/health` 200、`queue_dropped=0` |
| 主阶段采集器状态 | `received_packets=1049`、`packet_dropped=0`、`rejected_frames=4`、`trailing_acks_untracked=24`、`aggregated_segments=185`、`persisted_total=133`（`paired=131`、`request_only=1`、`incomplete=1`）、SQLite 批次 7、写延迟 P50=12.30ms / P95=12.91ms |
| `persisted_*` 合计查询保护 | 合计查询限定 300 ms，失败时回退上一次成功值并输出 `persisted_counts_stale` / `persisted_counts_age_seconds`；面板同步提示。该修复源自 Pi 基准中观测到的统计接口超时 |

## 6. 资源上限

- 流数、窗口、历史、缓冲字节、队列容量、批大小、socket buffer 均为显式参数并有范围校验。
- 单流缓冲字节上限触发后计入 `tcp_stream_resets`/`DropStats`，不会无界增长；重组窗口固定，历史环固定。
- 大段（TSO/GRO）按窗口切片喂入重组，计入 `tcp_aggregated_segments`（实测 183）。
- 队列有界：溢出计数并丢弃新事件，写入协程与 HTTP 服务不受影响。

## 7. 尚未完成 / 未验证

- Pi 3B 性能矩阵：已在 Pi 上实跑（459 个样本 / 908.6 s / 并发 5-100 / 69,292 笔持久化交易），结果与拐点见 `docs/http-audit-v04-pi-benchmark.md`；该基准使用合成 HTTP，不含真实车辆流量。
- 生产接口（`wlan0`）真实车辆 HTTP 观察：未启用、未部署；生产 `pinet-tls-audit.service` 未被改动。
- Web 面板尚未接真实认证；仅回环可见。未做浏览器截图验收。
- 生产 DNS 域名 → TCP 流归属关联（含共享 IP、ECH 外层/内层 SNI）：未实现。
- HTTPS/QUIC 内容、缓存正文命中：不可观察（协议限制），Range/ETag 缓存原型需另行自建 HTTP 源验证。

## 8. 复现

```sh
# 开发机（Docker + 特权容器，自动构建当前源码）
scripts/test-http-audit-isolated.sh

# 指定已编译二进制（例如 ARM64 交叉产物在 Pi 上跑）
PINET_BIN=/tmp/pinet-e2e scripts/test-http-audit-isolated.sh

# 常规校验
go test -race ./... && go vet ./... && npm --prefix frontend run build
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -o /tmp/pinet-http-arm64 ./cmd/pinet
```

## 9. RC 验收清单（HTTP Audit V0.4）

| 项 | 状态 | 证据 |
| --- | --- | --- |
| TCP 重组历史窗口与重传分类 | PASS（单测 + 真实 netem） | `internal/telemetry/tcp_stream_test.go`、netem 计数 |
| AF_PACKET → 流表 → 重组 | PASS | 隔离 e2e 日志主阶段计数 |
| TCP → HTTP 交易解析（Keep-Alive/HEAD/206/304/chunked/截断/RST） | PASS | `HTTP_AUDIT_VERIFY_PASS v4/v6` |
| 事件脱敏（无正文/URL 参数/Cookie/凭据/ETag 原文） | PASS | 库文件二进制扫描 |
| 有界异步队列 + SQLite V4 持久化 | PASS | 队列溢出、写满、SIGKILL 三项故障注入 |
| API 返回真实采集器状态 | PASS | `/api/http/stats` 全字段 |
| 前端面板展示真实状态与 `unavailable` | 已实现，浏览器验收 NOT_RUN | `frontend/src/HTTPAudit.vue` |
| Pi 3B 性能矩阵（459 样本 / 908.6 s / 并发 5-100 / 69,292 交易） | PASS | `docs/http-audit-v04-pi-benchmark.md`、`docs/benchmarks/http-audit-pi-20261211/` |
| 饱和行为（队列 512 打满、丢 15 事件、P95 1.37 s） | 已观测并记录 | 同上 §2、§4 |
| 生产服务隔离（TLS 审计/DNS/Tailscale 全程 active） | PASS | 采样器 `production_health=none` 全样本 |
| 生产部署（HTTP 采集） | NOT_AUTHORIZED | 未部署、未重启生产服务 |
