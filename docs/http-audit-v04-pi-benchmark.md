# HTTP Audit V0.4 — Pi 3B 30 分钟性能与隔离实测

日期：2026-12-11（Pi 本地时区 UTC+8；工件中的采样时刻为 UTC）。基准二进制 SHA-256：`753baedfedf60d09dab936b14aa0dc52e0318558f8e528cf8512a31c80af4e4a`（`cmd/pinet`，ARM64，与仓库提交一致）。

## 1. 环境与被测参数

- 设备：树莓派 3B，`Linux pi 6.18.65+rpt-rpi-v8` aarch64，内存 904 MiB；跑基准前 `throttled=0x0`、温度 37.5 °C、负载 0.19。
- 隔离：`ip netns` 命名空间 `hxb` + veth 对 `hg0`（主机侧 10.78.0.1，采集点）/ `hc0`（命名空间内 10.78.0.2，MAC `02:00:00:00:00:aa`）。未改动 `wlan0`、`eth1`、`tailscale0`、`hy_tun0`、路由、NAT、nftables、DNS 监听。数据库放在 `/tmp`（Pi 上为 tmpfs），结束后工件复制到 `/root/pinet-http-bench-results`。
- 采集参数：`-http-capture-window-bytes 16384 -http-capture-history-bytes 4096 -http-capture-max-flows 256 -http-capture-max-buffer-bytes 20971520 -http-capture-queue-capacity 512 -http-capture-batch-size 128 -http-capture-socket-buffer-bytes 8388608 -http-retention-days 7`，HMAC 密钥 32 字节 0600 文件。
- 负载源：`tests/integration/http-audit-app.py`（Python `ThreadingHTTPServer`），客户端与服务端都运行在同一台 Pi 的命名空间/主机侧。因此“整机 CPU”包含合成客户端与服务端自身开销；这是共置负载测试的固有属性，报告同时给出采集进程自身 CPU 与整机 CPU。
- 采样：`tests/integration/http-audit-pi-sample.py`，每轮读取进程 CPU/RSS/线程、整机 CPU、温度、`vcgencmd get_throttled`、采集器统计接口、sysfs 接口计数。实际得到 459 个样本、总时长 908.6 s（每次采样约 2 s，因为接口检查与 `systemctl` 调用）。
- 停止条件：RSS > 64 MiB、整机 CPU > 80% 持续 10 s、温度 > 75 °C、节流标志非 0x0、任一“运行前处于 active 的生产服务”退出、采集进程单核占用 > 140% 持续 20 s。采集进程 CPU > 25%（单核百分比）与 > 90% 只记为警告标志，因为“在合成负载下采集器消耗多少 CPU”本身就是被测指标。

## 2. 分阶段结果（真实数据）

事务速率由 `phases.txt` 中每阶段结束的接口快照差值计算（`persisted_total` 为持久化计数器）。SQLite 写延迟为采集器报告的“最近 4096 批次”分位数，因此饱和之后阶段边界会被历史批次污染，已在表下说明。

| 阶段 | 并发 | 事务/秒 | 采集进程 CPU（均值/峰值，单核%） | RSS 峰值 | 队列峰值 / 丢弃 | SQLite 写延迟 P50/P95/P99 (ms) | 内核 socket 丢包 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| pilot | 5 | 10.0 | 2.9 / 5.5 | 19.1 MiB | 1 / 0 | 3.3 / 5.8 / 6.1 | 0 |
| c10 | 10 | 19.9 | 11.7 / 34.1 | 28.4 MiB | 10 / 0 | 5.9 / 34.3 / 114.8 | 0 |
| c50 | 50 | 99.4 | 48.9 / 94.0 | 35.7 MiB | 78 / 0 | 18.8 / 427.4 / 709.3 | 0 |
| c100 | 100 | 197.8 | 90.6 / 105.3 | 42.8 MiB | **512（=队列容量）/ 15** | 31.2 / 1368.0 / 2189.1 | 0 |
| cdn | 3 条 9.7 MiB 音乐流（Range/206） | — | 102.7 / 104.9 | 41.0 MiB | 512 / 15 | 31.3 / 1368.0 / 2189.1 | **164** |
| steady | 20 | 39.7 | 82.4 / 91.0 | 31.8 MiB | 512 / 15 | 33.3 / 2314.9 / 2800.5 | 164（累计） |

累计计数（采集器日志，运行结束时的最终计数）：

- 收到帧 367,422；解析并发出 HTTP 交易 69,307；持久化写入 69,292；队列丢弃 15；SQLite 写错误 0。
- 内核 socket 丢包 164（全部发生在 3×9.7 MiB 音乐流突发期间，约 29 MiB 在 <10 s 内穿过 veth）。sysfs 接口计数 `rx_dropped`/`rx_missed_errors` 增量为 0，说明丢包在 AF_PACKET 套接字接收队列，而不是网卡/接口层。
- 拒绝帧 45、非 HTTP 载荷包 17、方向不确定包 6、采集错误 2、流表上限拒绝 0（256 流上限未被触发，活跃流峰值 100）。
- SQLite：`http_events` 69,292 行，`PRAGMA integrity_check` = ok，库文件 65.7 MB；主机名分布 `bench.test` 69,289 行、`iot102.music.126.net` 3 行。
- CDN 音乐流 3 条：状态 206 全部记录；其中 1 条 `completion=complete`，2 条 `completion=incomplete`（因 164 个丢包而未拼满），未被夸大为完成，声明长度仍按响应头记录。

由于 P50/P95/P99 是“最近 4096 批次”的滚动窗口，稳态阶段的分位数包含 c100/CDN 期间的慢批次；从每阶段结束快照可以看到拐点：约 20 事务/秒时 P95 ≈ 34 ms，约 100 事务/秒时 P95 ≈ 427 ms，约 200 事务/秒时 P95 ≈ 1.37 s 且持久化队列打满。

## 3. 资源与生产隔离

- 采集进程 RSS 峰值 42.8 MiB（阈值 64 MiB，未触发停止），线程数峰值 11。
- 采集进程 CPU：全过程中位数 40.7%（单核百分比），峰值 105.3%；262 个样本带 `pinet_cpu_above_25pct_of_one_core` 警告，40 个样本带 `pinet_cpu_saturated_one_core`；`>140% 持续 20 s` 的停止条件未触发。
- 整机 CPU 峰值 59.96%（含合成客户端与服务端）；阈值 80% 未触发。
- 温度峰值 51.0 °C（阈值 75 °C），全程 `throttled=0x0`（无欠压/降频）。
- 生产健康：459 个样本中 `production_health` 均为 `none`（即运行前 active 的 `pinet-domain-filter`、`pinet-tls-audit`、`tailscaled` 全程保持 active；`hysteria-server` 在基准前已是 inactive，未计入停止条件）。生产 TLS 审计接口在基准开始时报告 `received_packets=795443`、`queue_drops=0`；结束时脚本因统计接口超时未写出“after”块（见第 5 节）。
- 采样期间有 3/459 个样本未能取到采集器统计（c100、cdn、steady 各 1 次），原因是 `/api/http/stats` 里的 SQLite 计数查询在高写入压力下超过 5 s 超时。

## 4. 结论与容量判断

- 在 Pi 3B 上，明文 HTTP 被动采集链路在约 **20 事务/秒** 时几乎无感（P95 ≈ 34 ms），约 **100 事务/秒** 时 SQLite 写路径成为瓶颈（P95 ≈ 0.43 s），约 **200 事务/秒** 时持久化队列（容量 512）被打满并丢弃 15 个事件，同时采集线程占满一个 CPU 核。
- 车辆真实明文 HTTP 速率远低于该量级（每分钟个位数量级），因此 100 事务/秒已提供数量级余量；但 **不应**把该数字当作“生产保证”，它是共置合成负载下的观测值。
- 大流量突发（3×9.7 MiB 音乐下载）会让单协程 AF_PACKET 读取路径丢包（164 个），表现为交易 `incomplete`；这是被动观察的固有限制，已在事件中如实记录，而不是补全。
- 停止护栏未被触发，生产服务与 TLS 审计服务未受影响；基准结束后 `wlan0`/生产进程状态与开始时一致。

## 5. 发现的问题（已在下一轮处理或记录为后续）

1. 首次上 Pi 时 `-http-capture-max-flows 512 -http-capture-window-bytes 16384 -http-capture-history-bytes 4096 -http-capture-max-buffer-bytes 8388608` 组合被拒绝，但错误信息与“单段超过窗口”相同（`ErrTCPWindow`），难以定位。已在提交 `347efb1` 改为显式的 `ErrTCPBufferBudget` 文本并在 `-http-capture-*` 参数校验阶段给出数字。
2. `PACKET_STATISTICS` 在 Pi 内核上可用（本次报告 `kernel_dropped=164`）。此前“Pi 上不可用”的判断来自采集器因参数预算错误而未启动；已在提交 `347efb1` 中一并补充 sysfs 接口计数作为独立指标（两者含义不同，报告中不混用）。旧的生产 TLS 审计二进制（`pinet-8929311`）仍报告 `kernel_drops: null`，属于旧版本行为。
3. `/api/http/stats` 在内部执行 SQLite 合计查询，高写入负载下会慢到超过调用方超时（本基准出现 3 次；运行末尾的最终统计查询也超时，导致最后一段汇总与“production after”块缺失）。**基准之后已修复**：合计查询改为 300 ms 有界上下文，失败时回退到上一次成功值并标记 `persisted_counts_stale` / `persisted_counts_age_seconds`；前端也会显示该陈旧标记。修复未回灌到本次基准数据，表中的超时仍是那次运行的真实观测。
4. 队列在饱和时丢弃 15 个事件（`queue_dropped` 已计数，SQLite 无写错误）。建议在高速率场景把批量从 128 降到 32 或提高刷新频率，本次未调参以免掩盖真实拐点。

## 6. 工件

`docs/benchmarks/http-audit-pi-20261211/`：

- `sample.csv`：459 行每秒资源与采集统计时序（含警告标志、sysfs 接口计数）。
- `phases.txt`：每阶段起止时间与阶段结束时的完整采集器统计与写延迟分位数。
- `pinet.log`：采集器启动/关闭与最终计数。
- `production.txt`：基准前的生产服务、TLS 审计接口、节流标志、温度、内存快照。
- `sampler.log`：采样器标准输出，本次为空文件（没有任何停止事件写出）。

Pi 上的 SQLite 数据库（65.7 MB）留在 `/tmp/pinet-http-bench/bench.db`（tmpfs，重启即消失），未纳入仓库；本次未把真实车辆流量纳入该基准，全部数据为合成 HTTP。
