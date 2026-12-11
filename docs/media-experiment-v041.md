# V0.4.1 媒体流量实验准备（P0-2 至 P0-7）

本文记录 PiNet 为真实车辆媒体流量实验准备的部分：独立实验进程、每秒资源监视、
保护性自动停止、域名归因、按内核包时间的阶段归因、HTTP 分析与自动生成报告。
P0-1（AF_PACKET 接收路径丢包）见 `docs/http-audit-v04-receive-path.md`。

本轮不部署、不做真实车辆实验、不改生产 DNS/防火墙/路由/AP/既有服务、不启用
MITM。所有管理接口仅绑回环，且没有用户认证（回环限制不等于认证）。

## 实验进程

`cmd/pinet-media` 是独立进程：自己的 SQLite 文件、自己的 AF_PACKET 套接字、
自己的回环 API（默认 `127.0.0.1:18092`），不读写 `pinet` 或 `pinet-tls-audit`
的数据库，也不重启它们。启动时强制：

- `-api` 必须是回环地址，`0.0.0.0`、局域网地址、空主机均拒绝；
- 证据来源 `-dns-api`（默认 `http://127.0.0.1:18080`）与 `-tls-api`
  （默认 `http://127.0.0.1:18081`）必须是明文 http 且解析到回环地址；
- 采集配置沿用 HTTP 审计的缓冲预算校验（流数 × 2 ×（窗口 + 历史）≤ 总预算）。

典型命令（开发主机上的隔离命名空间已在Pi实测，见 P0-1 文档）：

```sh
pinet-media \
  -interface wlan0 -client-ip 100.64.66.67 -client-mac 4c:fc:aa:8e:fc:5e \
  -ports 80 -db /var/lib/pinet-media/experiment.db -key-file /etc/pinet/http-hmac.key \
  -api 127.0.0.1:18092 -report-dir /root/pinet-media-report \
  -max-duration 30m -rss-limit-bytes 67108864 -temp-limit-mc 65000
```

关键标志（`pinet-media -h` 为权威列表）：

| 标志 | 默认 | 作用 |
| --- | --- | --- |
| `-max-duration` | 30m | 实验硬上限，另有定时器兜底 |
| `-rss-limit-bytes` | 67108864 | 采集进程 RSS（含历史峰值）上限 |
| `-temp-limit-mc` | 65000 | CPU 温度上限（毫摄氏度） |
| `-queue-high-percent` / `-queue-high-samples` | 90 / 3 | 队列水位连续采样停止 |
| `-cpu-limit-percent` / `-cpu-hold-seconds` | 90 / 15 | 单核 CPU 比例与持续时长 |
| `-min-available-bytes` | 134217728 | 机器可用内存下限 |
| `-monitor-interval` / `-monitor-samples` | 1s / 1860 | 资源采样间隔与保留样本数 |
| `-mark-snap-window` | 5s | 手动标记可向最近包到达时间吸附的范围 |
| `-report-dir` | 空 | 结束时写报告文件的目录（空=不写） |
| `-report-transactions` | 20000 | 报告保留在内存中的事务条数 |
| `-dns-api` / `-tls-api` / `-correlation-interval` | 见上 | 证据来源与刷新间隔 |

## P0-2 每秒资源监视

`internal/media/monitor.go` 用单调时钟排程每秒采样一次，只读 procfs 与采集器
已经发布的计数器，慢采样不会拖住接收循环。字段区分三种量：累计值、增量、峰值
（RSS 与历史峰值 VmHWM 都记录；`PACKET_STATISTICS` 只由采集器读取一次，作为
计数器+增量发布给监视器，避免二次读套接字）。采样间隔超过 2.5 秒标记为
`clock_jump`，不会伪装成正常 1 秒间隔。计数器不可用时标
`*_known=false`，不按 0 处理。

## P0-3 保护性自动停止

`internal/media/guard.go` 每次采样判定，首个触发原因即停止：时长、RSS（含峰值）、
温度、队列水位连续 3 次达 90%、单核 CPU 90% 持续 15 秒、可用内存低于 128 MiB。
任何一层出现新增丢包（套接字丢包、接口丢包/溢出/错误、队列丢弃、SQLite 写错误）
都会停止。`Limits.Validate()` 拒绝把丢包停止关掉或放宽到超出 Pi 3B 可承受范围。

停止顺序：停止收包 → 停止接受标记 → 排空持久化队列 → 完成 SQLite 提交 → 记录
停止原因与最后资源状态 → 计算 `capture_integrity`（由丢包计数器得出，实验未
评估前为 `null`，不默认 true）。

## P0-4 域名归因（观测与推断分离）

证据等级从高到低：`http_host_header`（明文 Host，直接观测）→
`tls_clienthello_sni`（观测到名字，内容未解密）→ `tls_outer_sni_only`
（ECH 外层认证名，真实服务名不可见，按推断处理）→
`dns_answer_ttl_window`（DNS 响应推断，仅在服务器实际下发的 TTL 内有效，
TTL 上限截断为 30 分钟，答案晚于该包时间不可用）→
`dns_query_observed`（只见查询、未见应答，绑定字段 `bound_to_flow=false`，
只作上下文，绝不给流量命名）。

- 同一地址解析出多个域名时，`shared_ip=true`，DNS 推断被稀释；该地址上直接
  观测到的 Host/SNI 不被稀释。
- 没有绑定证据时进入 `unknown` 桶，不猜测、不丢弃。
- 证据来自既有回环服务：网关 DNS 清单与独立 TLS 审计 API；不启动第二套 DNS
  捕获，不解密。为了让 TTL 推断成为可能，网关 DNS 清单新增 `resolved_ips`
  （含每条记录的 TTL）；此前应答地址只在过滤器内部使用，任何分析进程都读不到。
- 来源健康与来源为空分别报告：读失败保留 `last_error` 与 `last_ok_at`，分页
  截断标 `truncated=true`。

## P0-5 阶段与按内核包时间的归因

`internal/media/phases.go`：`idle → play_start → play_stable → play_stop →
repeat_start → repeat_stable → repeat_stop → finished`。`idle` 由进程基线自动
打开（`auto_baseline`），结束由 `auto_stop` 关闭并记录守护原因。阶段只能接在
前一个之后，跳过的标记被拒绝并留在 `rejected_marks`；`finished` 可接在任意阶段
之后（播放可提前结束）。

手动标记向最近一次真实包到达时间吸附（默认 5 秒窗口），因此边界是包接收时间而
不是操作员打完字的瞬间；附近没有观测时退回墙上时钟并标 `boundary_uncertain` +
说明操作员反应时间落在边界内；标记与包边界相差 15 秒以上同样标记为不确定；包时间
晚于标记时间视为时钟故障并拒绝。只有采集确实报告内核套接字时间戳时才声明
`kernel_clock`。

按阶段的字节统计严格分层（`internal/media/accounting.go`）：

| 字段 | 含义 | 不含 |
| --- | --- | --- |
| `upload/download_ip_bytes` | 接受观测的 IP 层字节 | 不含本机未收到的包；含 IP/TCP 头与重传 |
| `upload/download_tcp_payload_bytes` | 重组实际交付给解析器的字节 | 不含 IP/TCP 头，不含重传重复计数 |
| 重传总数 | 按 TCP 流聚合 | 不按阶段拆分（拆分需要每包分类，现无计数器） |

HTTP 事务按事件携带的内核接收时间归入阶段。标记到达之前已计入的字节留在原阶段
（边界不后退）。包时间落在所有区间之外（时钟跳变、早于基线）进入
`unattributed_by_time` 桶并说明原因。每阶段另有域名分解，域名数超上限时合并为
`other_domains` 并注明合并。

## P0-6 HTTP 分析

`internal/media/http_analysis.go` 按域名汇总：事务数、方法、状态码、Range 请求、
200/206/304、声明 Content-Length 合计与出现次数、观测 TCP payload 合计与出现次数、
内容类型、缓存指令、路径类别、不同 ETag 数与 ETag 复用事务数、TCP 连接数与复用
连接数（同一流上多于一条事务）、按阶段的事务分布，以及名称来源与相应边界说明。

重复播放相关一律为候选（candidate），每条都写明“不能证明什么”：
`etag_reused`、`content_range_overlap`、`same_target_re-requested`、
`phase_without_new_request`（某阶段有流量但没有新事务）。

## P0-7 自动报告

`-report-dir` 时，实验结束自动写出带时间戳的子目录（同名冲突自动加后缀，绝不覆盖）：

- `report.md`：中文实验报告（实验范围、五层丢包表、资源与阈值、阶段时间线、
  按域名 HTTP 分析、重复播放候选、方法边界、事务覆盖）；
- `report.json`：同一份数据的机器可读形式；
- `timeline.json`：阶段区间与阶段合计；
- `samples.jsonl`：逐秒资源采样原始记录；
- `CHECKSUMS.txt`：以上文件的 SHA-256。

运行中可用 `GET /api/media/report` 取同一份 JSON；`POST /api/media/report` 在不
结束实验的情况下补写文件（未配置 `-report-dir` 时返回 503 而不是静默成功）。

其他端点：`/api/media/health`、`/api/media/monitor`、`/api/media/state`、
`/api/media/domains`、`/api/media/attribution?server_ip=`、
`/api/media/phases`、`POST /api/media/mark?phase=&packet_at=`。

操作员标记：`pinet-media-mark -api http://127.0.0.1:18092 play_start`；非回环
API、未知阶段名在发出请求前即拒绝；被实验拒绝时以非零退出并打印拒绝原因。

## 五层丢包（不得混为一谈）

| 层 | 计数器 | 本平台可用 |
| --- | --- | --- |
| AF_PACKET 套接字 | `PACKET_STATISTICS` | Pi 内核 6.18.65+rpt-rpi-v8 不提供，按未知处理 |
| 网卡/驱动 | `/sys/class/net/<iface>/statistics/` | 可用（接口级，含本机全部流量） |
| TCP 重组 | 窗口溢出、未交付字节、重传/重复段分类 | 可用 |
| 持久化队列 | 队列深度/峰值/丢弃 | 可用 |
| SQLite | 写错误、清理错误 | 可用 |

## P0-8 Web 实验面板

`frontend/src/MediaExperiment.vue` 是同一个 Vue 应用中的独立面板，`pinet-media`
也用同一份内嵌前端（`internal/web`）在实验 API 地址上服务，因此操作员在
`http://127.0.0.1:18092/#media-experiment` 就能看到：

- 状态行：运行/结束、停止原因、采集完整性（未评估时明确写未评估）、报文时刻来源、
  哪些阶段边界是内核精确的、哪些边界不确定；
- 资源卡片：RSS 最近/峰值、CPU 峰值、温度、节流标志、最低可用内存、时钟跳变；
  读数不可用时显示"不可用"，不按 0 处理；
- 五层丢包卡片（AF_PACKET、网卡、TCP 重组、持久化队列、SQLite），
  不可用的计数器仍显示"不可用"；
- 阶段时间线表：每阶段时长、边界时钟来源、是否不确定、观测包数、IP 上下行、
  payload 上下行、HTTP 事务与状态码，外加 `unattributed_by_time` 行与边界 caveat；
- 域名归因表：名称来源（HTTP Host / SNI / ECH 外层 / DNS TTL 推断 / 无法命名）、
  观测或推断、共享地址标注、声明长度合计与观测 payload 合计并列；
- 重复播放候选表（每条都带"不能证明"）与证据来源健康表
  （是否配置、是否可用、已读记录数、是否截断、最近错误）；
- 方法边界清单（与报告文件同一来源）。

浏览器验收由 `scripts/test-media-web-render.sh` 驱动：在一次性 Docker 容器里建立
netns + veth，用 `http-audit-app.py music-server/music-client` 产生 NetEase 风格的
合成音频流量，用 `media-fake-services.py` 顶替网关 DNS 清单与 TLS 审计 API
（含每条应答的 TTL），再用 `pinet-media-mark` 依次标记
`play_start → play_stable → play_stop → repeat_start → repeat_stable → finished`，
最后由无界面 Chromium 抓取 DOM 与截图。断言内容包括：七个阶段全部出现、
`iot102.music.126.net` 以 `http_host_header` 归因并标注共享地址、
`etag_reused` 候选跨 `play_start`/`repeat_start`、`content_range_overlap` 候选、
六条标记中除首次标记（当时还没有流量，退回墙上时钟并标不确定）外均为
`kernel_packet_clock`、五层丢包与"不可用"读数、以及报告目录里的五个文件。

`docs/screenshots/pinet-media-experiment-panel.png` 是这条链路的截图证据。

与 HTTP 审计面板的抓取差异：HTTP 审计面板用普通加载加重试即可；实验面板的普通
加载总在首次轮询应答前就被 dump，因此同一脚本会依次尝试普通加载、
`--virtual-time-budget=8000`、`--timeout=8000` 等策略，并记录哪种真正渲染出来。
`--virtual-time-budget` 会压缩虚拟时间，可能让网络应答落在虚拟时间之后，所以两个
面板不能共用同一组抓取参数，脚本会把实际生效的参数打印出来。

## 本轮未做

- Pi 3B 上 `pinet-media` 的资源矩阵实测（本轮为单元测试 + 交叉编译 + 上一次
  HTTP 审计基线数据；实验进程尚未在 Pi 上跑过完整 30 分钟）。
- 真实车辆实验与真实报告（需单独授权）。
- 用户认证仍未实现。
