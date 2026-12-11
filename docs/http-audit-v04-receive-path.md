# HTTP 采集接收路径性能定位与修复（P0-1）

对象：`pinet` 内嵌的被动 HTTP/1 采集器（AF_PACKET → TCP 双向重组 → HTTP/1 解析 → 有界异步队列 → SQLite）。
动机：上一轮 Pi 3B 基准在三路约 9.7 MiB 音频突发时出现 164 个 AF_PACKET socket 丢包。本轮在隔离矩阵里复现并定位，总量 666 个丢包（错峰三路突发 356、Range 分段 310），并伴随 5 笔 `incomplete` 交易。

## 1. 定位到的原因（按实测排序）

1. TCP 重组热路径按字节做取模与逐字节比较/拷贝：`internal/telemetry/tcp_stream.go` 的插入检查、插入写入、消费扫描三处都是 `for i, b := range payload { j := (head+rel+i) % len(data) … }`。在 A53 上，29 MiB 音频体要付出多趟带取模的逐字节工作。
2. 接收循环每报文一次 `Recvfrom` 系统调用，且每报文调用一次 `time.Now()`；GRO/TSO 让单报文携带最多 64 KiB，但小报文场景系统调用占比很高。
3. `ParseHTTPFrame` 每报文构造一次客户端 MAC 字符串（一次堆分配），且 `ClientMAC` 字段其实永远等于配置值。
4. 超过重组窗口的观察（AF_PACKET 上看到的 GRO 大段）被强行切成 `window/2` 的片段递归处理，每片都要再走一遍窗口与插入逻辑。
5. 顺序到达且窗口为空时（正常 TCP 稳态）仍然把整段复制进窗口再消费，多一次全量内存拷贝。

不是原因（实测排除）：异步持久化队列没有阻塞接收线程（`queue_dropped=0`、`queue_max_depth≤3`）；SQLite 不是瓶颈（`sqlite_write_errors=0`）；GC 停顿不是主要项（每 9.7 MiB 对象约 82 次分配，且与字节数无关）。

## 2. 改动

- `internal/telemetry/tcp_stream.go`
  - 新增顺序直达快路径：`rel == 0 && buffered == 0 && !finSet` 时把报文段直接交给消费者，不做中间拷贝；只有用于重传分类的有界历史环保留副本。超过窗口的观察在同一路径整体交付，不再分片。
  - 慢路径改为按连续区间（环形窗口最多两段）处理：冲突检查用区间扫描，插入用 `copy`，存在标记用 0/1 字节数组配合 `bytes.Count` 一次统计，取消逐字节取模。
  - 新增计数：`WindowOverflows`（窗口溢出，重组层丢失）、`DirectSegments`、`BufferedSegments`、`DiscardedBytes`、`DiscardedStreams`。
  - 消费回调错误在快路径与排空路径都向上返回，不再被吞掉。
- `internal/telemetry/tcp_duplex.go`：流关闭时把尚未交付的缓冲字节计入 `DiscardedBytes`/`DiscardedStreams`，并聚合新增计数器。
- `adapters/linux/http_capture_receive.go`（新增）：`recvmmsg` 批量收包（32 槽，槽缓冲常驻约 2.1 MiB）、`SO_TIMESTAMPNS_NEW`/`SO_TIMESTAMPNS` 内核收包时间戳、控制报文解析（含 `SCM_TIMESTAMPNS_NEW`=0x40、`SCM_TIMESTAMPNS`、传统 `SCM_TIMESTAMP` 的微秒转换），缺失/为 0/陌生控制报文一律按“没有时间”处理，不伪造 1970。
- `adapters/linux/http_capture.go`：批量收包循环 + 单包 `recvmsg` 回退；区分报文时刻（内核收包时间，用于报告归属）与流簿记时钟（应用时钟，防止乱序报文被误判为流重启）；新增 `Truncated`、`TimestampsMissing`、`SocketBufferWant/Set/Forced`、`FrameBuffersBytes`；读回 `SO_RCVBUF` 实际值而不是假设。
- `adapters/linux/http_frame.go`：去掉每报文的 MAC 字符串构造（校验保留，值由采集器缓存提供）。
- `cmd/pinet/main.go` + `frontend/src/HTTPAudit.vue`：暴露分层丢包与接收路径指标（见第 4 节）。

## 3. 单核热路径吞吐（开发机 x86 `-cpu 1`，Go 1.27.4）

| 基准 | 修复前 | 修复后 |
|---|---:|---:|
| 9.7 MiB 音频体，1448 字节顺序段 | 151.8 MB/s | 13,962 MB/s |
| 同一对象，64 KiB GRO 观察 | 180.7 MB/s | 138,207 MB/s |
| 2 MB 体，每三段一段乱序（缓冲慢路径） | 151.4 MB/s | 2,432 MB/s |
| `ParseHTTPFrame`（双向 1448 字节帧） | 1,523 MB/s | 9,938 MB/s |

复现：

```sh
go test -run '^$' -bench 'Media|Reordered|InsertWindow' -benchtime 10x -cpu 1 ./internal/telemetry
go test -run '^$' -bench 'ParseHTTPFrame' -benchtime 20x -cpu 1 ./adapters/linux
```

## 4. 五个层级的丢弃必须分开

| 层级 | 指标 | 来源 | 读取者 |
|---|---|---|---|
| AF_PACKET socket | `packet_dropped`（`PACKET_STATISTICS`） | 采集套接字 | 仅采集器自身，每秒一次，单一所有者 |
| 网卡 | `interface_rx_dropped_since_start`、`interface_rx_missed_errors_since_start`、`interface_rx_errors_since_start` | `/sys/class/net/<iface>/statistics` | 采集器每秒一次 |
| TCP 重组 | `tcp_window_overflows`、`tcp_discarded_bytes`、`tcp_discarded_streams`、`tcp_stream_resets` | 重组/流管理器 | 内部计数 |
| 持久化队列 | `queue_dropped`、`queue_depth`、`queue_max_depth` | 有界异步写入器 | 内部计数 |
| SQLite | `sqlite_write_errors` | 写入器 | 内部计数 |

面板底部明确写出这五类计数不可互相代替；`incomplete` 交易不会被改写成 `complete`。

## 5. Pi 3B 隔离矩阵对照（`mxg`/`mxc` veth，子命名空间内客户端；生产接口无测试流量）

- 修复前二进制 `b75c4f1117c57a1c…`（HEAD 22bf2d0），修复后 `36a64150630b74ec…`。
- 场景：单流 9.7 MiB、三路并发、三路错峰、Range 分段、Keep-Alive 长连接、12 路短连接突发；整形为每流 5 / 20 Mbps，另有未整形（veth + TSO 尽力速率）。
- 结果汇总：socket 丢包 666 → **0**；网卡丢包 0 → 0；不完整交易 5 → **0**；队列丢弃 0；SQLite 写错误 0；采集进程单核 CPU 峰值 94% → **24%**；RSS 峰值 22.0 → 25.7 MiB（批量槽缓冲 2.1 MiB 常驻，属预期上升）；最高温度 42.4 → 41.9 °C，`throttled=0x0`。


下表是修复后最终二进制（ARM64 SHA-256 前缀 `4c599aa2d3d78cec`）在全矩阵下的结果；对照列（修复前）只有 5 Mbps / 20 Mbps / 未整形三档，因为对照跑在快速矩阵上。

| 场景 | 每流目标 Mbps | 实测聚合 Mbps | HTTP 交易 | socket 丢包 | 网卡丢包 | 队列丢弃 | SQLite 错误 | 不完整交易 | 采集进程单核 CPU% 峰 | RSS 峰 MiB | 温度峰 °C |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| single97 | 未整形 | 1557.82 | 1 | 0 | 0 | 0 | 0 | 0 | 16.0 | 27.1 | 42.9 |
| single97 | 1 | 1.02 | 1 | 0 | 0 | 0 | 0 | 0 | 2.0 | 15.6 | 42.9 |
| single97 | 5 | 5.03 | 1 | 0 | 0 | 0 | 0 | 0 | 8.0 | 24.0 | 42.9 |
| single97 | 10 | 10.02 | 1 | 0 | 0 | 0 | 0 | 0 | 13.0 | 25.6 | 42.9 |
| single97 | 20 | 20.02 | 1 | 0 | 0 | 0 | 0 | 0 | 16.0 | 25.6 | 42.9 |
| triple97 | 未整形 | 1669.1 | 3 | 0 | 0 | 0 | 0 | 0 | 19.0 | 27.1 | 42.9 |
| triple97 | 1 | 3.04 | 3 | 0 | 0 | 0 | 0 | 0 | 2.0 | 16.5 | 42.9 |
| triple97 | 5 | 15.05 | 3 | 0 | 0 | 0 | 0 | 0 | 8.0 | 24.7 | 42.9 |
| triple97 | 10 | 30.04 | 3 | 0 | 0 | 0 | 0 | 0 | 13.0 | 25.6 | 42.9 |
| triple97 | 20 | 59.92 | 3 | 0 | 0 | 0 | 0 | 0 | 16.0 | 25.6 | 42.9 |
| triple97_staggered | 未整形 | 4673.47 | 3 | 0 | 0 | 0 | 0 | 0 | 19.0 | 27.3 | 42.9 |
| triple97_staggered | 1 | 3.05 | 3 | 0 | 0 | 0 | 0 | 0 | 2.0 | 18.1 | 42.9 |
| triple97_staggered | 5 | 15.06 | 3 | 0 | 0 | 0 | 0 | 0 | 8.0 | 25.6 | 42.9 |
| triple97_staggered | 10 | 30.07 | 3 | 0 | 0 | 0 | 0 | 0 | 13.0 | 25.6 | 42.9 |
| triple97_staggered | 20 | 60.07 | 3 | 0 | 0 | 0 | 0 | 0 | 16.0 | 25.6 | 42.9 |
| range_segments | 未整形 | 730.23 | 114 | 0 | 0 | 0 | 0 | 0 | 27.0 | 27.3 | 42.9 |
| range_segments | 1 | 3.04 | 15 | 0 | 0 | 0 | 0 | 0 | 2.0 | 18.8 | 42.9 |
| range_segments | 5 | 15.02 | 69 | 0 | 0 | 0 | 0 | 0 | 8.0 | 25.6 | 42.9 |
| range_segments | 10 | 29.84 | 114 | 0 | 0 | 0 | 0 | 0 | 13.0 | 25.6 | 42.9 |
| range_segments | 20 | 58.86 | 114 | 0 | 0 | 0 | 0 | 0 | 16.0 | 25.6 | 42.9 |
| keepalive_long | 未整形 | 240.0 | 12 | 0 | 0 | 0 | 0 | 0 | 27.0 | 27.3 | 42.9 |
| keepalive_long | 1 | 3.27 | 12 | 0 | 0 | 0 | 0 | 0 | 4.0 | 19.3 | 42.9 |
| keepalive_long | 5 | 15.74 | 12 | 0 | 0 | 0 | 0 | 0 | 8.0 | 25.6 | 42.9 |
| keepalive_long | 10 | 30.97 | 12 | 0 | 0 | 0 | 0 | 0 | 13.0 | 25.6 | 42.9 |
| keepalive_long | 20 | 56.47 | 12 | 0 | 0 | 0 | 0 | 0 | 16.0 | 25.6 | 42.9 |
| shortconn_burst | 未整形 | 32.27 | 60 | 0 | 0 | 0 | 0 | 0 | 27.0 | 28.0 | 42.9 |
| shortconn_burst | 1 | 10.43 | 60 | 0 | 0 | 0 | 0 | 0 | 8.0 | 21.9 | 42.9 |
| shortconn_burst | 5 | 62.95 | 60 | 0 | 0 | 0 | 0 | 0 | 13.0 | 25.6 | 42.9 |
| shortconn_burst | 10 | 109.71 | 60 | 0 | 0 | 0 | 0 | 0 | 16.0 | 25.6 | 42.9 |
| shortconn_burst | 20 | 32.0 | 60 | 0 | 0 | 0 | 0 | 0 | 16.0 | 27.1 | 42.9 |

全矩阵汇总：30 个场景、821 笔 HTTP 交易，AF_PACKET socket 丢包 0、网卡丢包 0、队列丢弃 0、SQLite 写错误 0、不完整交易 0；观测到 TCP 重传 4 次（如实记录，不影响交易完整性）；采集进程 RSS 峰值 28.0 MiB、单核 CPU 峰值 27%、最高温度 42.9 °C、`throttled=0x0`。采样器 228 个样本的间隔全部为 1.000 秒，说明每秒采样连续无缺样。

对照（快速矩阵，修复前 `b75c4f1117c57a1c` → 修复中 `36a64150630b74ec`）：

| 场景 | 每流目标 Mbps | 实测聚合 Mbps | 交易 | 丢包(前→后) | 网卡丢包 | 不完整交易(前→后) | 采集进程单核 CPU%(前→后) |
|---|---:|---:|---:|---:|---:|---:|---:|
| single97 | 未整形 | 1557.82 | 1 | 0 → 0 | 0 → 0 | 0 → 0 | 62 → 19 |
| single97 | 5 | 5.03 | 1 | 0 → 0 | 0 → 0 | 0 → 0 | 8 → 2 |
| single97 | 20 | 20.02 | 1 | 0 → 0 | 0 → 0 | 0 → 0 | 43 → 19 |
| triple97 | 未整形 | 1557.82 | 3 | 0 → 0 | 0 → 0 | 3 → 0 | 94 → 19 |
| triple97 | 5 | 15.06 | 3 | 0 → 0 | 0 → 0 | 0 → 0 | 13 → 3 |
| triple97 | 20 | 59.92 | 3 | 0 → 0 | 0 → 0 | 0 → 0 | 45 → 19 |
| triple97_staggered | 未整形 | 4673.47 | 3 | 356 → 0 | 0 → 0 | 0 → 0 | 94 → 19 |
| triple97_staggered | 5 | 15.08 | 3 | 0 → 0 | 0 → 0 | 0 → 0 | 15 → 3 |
| triple97_staggered | 20 | 60.07 | 3 | 0 → 0 | 0 → 0 | 0 → 0 | 48 → 19 |
| range_segments | 未整形 | 708.1 | 114 | 310 → 0 | 0 → 0 | 2 → 0 | 94 → 19 |
| range_segments | 5 | 15.02 | 69 | 0 → 0 | 0 → 0 | 0 → 0 | 19 → 4 |
| range_segments | 20 | 58.86 | 114 | 0 → 0 | 0 → 0 | 0 → 0 | 52 → 19 |
| keepalive_long | 未整形 | 192 | 12 | 0 → 0 | 0 → 0 | 0 → 0 | 94 → 19 |
| keepalive_long | 5 | 15.74 | 12 | 0 → 0 | 0 → 0 | 0 → 0 | 19 → 4 |
| keepalive_long | 20 | 56.47 | 12 | 0 → 0 | 0 → 0 | 0 → 0 | 52 → 19 |
| shortconn_burst | 未整形 | 32.82 | 60 | 0 → 0 | 0 → 0 | 0 → 0 | 94 → 24 |
| shortconn_burst | 5 | 61.94 | 60 | 0 → 0 | 0 → 0 | 0 → 0 | 43 → 19 |
| shortconn_burst | 20 | 142.22 | 60 | 0 → 0 | 0 → 0 | 0 → 0 | 52 → 19 |


完整原始数据：`docs/media-burst/bench-before.json`、`bench-after.json`、`bench-final.json`、`resources-final.jsonl`；
可复现命令见 `docs/media-experiment-v041-pi-benchmark.md`。

## 6. 仍未解决与边界

- 接收、重组、解析仍在同一 goroutine 内串行；本轮把单位成本降下来，但没有做多 socket 并行。
- 批量槽缓冲常驻约 2.1 MiB，加上 8 MiB socket 缓冲，计入 RSS 预算；全矩阵实测 RSS 峰值 28.0 MiB，仍在 64 MiB 目标内。
- `PACKET_STATISTICS` 在 Pi 内核上可用（本轮 `packet_dropped_available=true`），但仍只有采集器每秒读一次；两次读取之间的丢包只能事后看到。
- 未整形突发仍受限于单一采集线程：本轮未整形三路并发（约 1.5–4.7 Gbit/s 表观速率、29 MiB/约 2 秒）已经 0 丢包，但这不是任意速率的保证值。
- 内核时间戳依赖 `SO_TIMESTAMPNS_NEW`；若内核不支持，`packet_timestamp_source` 会显示 `application_clock`，此时报文时刻只是应用收包时刻，不能当内核收包时间使用。
