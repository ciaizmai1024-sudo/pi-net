# 流媒体流量观察原型（仅隔离开发）

`cmd/pinet-traffic-observe` 是手工启动、单接口、单客户端 IP 与 Ethernet MAC 的 AF_PACKET 元数据原型，未接入 PiNet 服务，也未部署生产。它不写原始包或应用层载荷；退出时向 stdout 输出 JSON。必须明确传入接口、IP、MAC 和可选采集时长，默认不自行启动。运行需要 CAP_NET_RAW；实验输出为敏感访问元数据，应使用私有目录。

## 口径及限制

- 上/下行 IP 层字节包含 IP 和 TCP/UDP 头及可能的重传，不包含 Ethernet 头，不等于歌曲或应用有效载荷大小；时间为首末包的**观测范围**，不是可靠的真实连接建立/关闭时间。
- 按归一化五元组聚合，缺少 SYN/FIN 生命周期检测和五元组复用处理，不能视为精确连接数。最高 2,048 个五元组，超限包单独计数；同时输出内核 socket 丢包计数（读取不可用时为 null）。
- 只在一个接口统计；禁止把多接口或 NAT 前后观测直接相加。硬件卸载、GRO/GSO 和链路加密可能改变观察到的分段、包数和计数，需要在目标设备验证。按自然秒聚合的峰值不等于滑动窗口真实瞬时峰值；平均值按首末观察时间计算，单包时不可用。
- 目前仅支持直接承载 TCP/UDP 的 IPv4/IPv6 和最多两层 VLAN；IPv4 分片、IPv6 扩展头、非目标客户端、其他协议均不解析并计入统一的 rejected/unmatched。缺包时不能报告完整流量。
- 未实现 DNS/SNI 关联、域名分类或分阶段域名排行；JSON 明确标注 domain correlation 和真实连接生命周期 unavailable。开发观察器的 `-interactive-stages` 可从 stdin 接受 baseline/play_1/play_2/play_3/other_song/replay/cooldown/finish；使用 `SO_TIMESTAMPNS_NEW`（失败时尝试旧接口）及 `recvmsg` 取得的内核软件 `CLOCK_REALTIME` 时间戳归属阶段。读到排队旧包时可按先前阶段归属；切换确认时间写 stderr，最终结果写 stdout。它目前不读取旧 `pinet-music-mark` JSONL；时间戳缺失或截断的包计入未归属，不能当成零流量。时钟跳变检测、队列延迟和 finish 边界仍未完成端到端验收，finish 未排空内核队列，故**不能声称完整或精确**。不记录原始载荷。不得将 IP 猜作网易云或任何具体歌曲，也不得以此判断车机是否缓存。

## 观察方案比较

- Conntrack accounting 能提供连接级 IP 层累计计数，开销和新旧流行为须实测；生产当前关闭，不得未经授权改变内核设置。连接消失或轮询间隙可能丢失短流。
- AF_PACKET 不改变转发策略，可在单接口按客户端范围观察，但用户态处理、丢包、接口方向和 offload 须实测；捕获权限较高，临时缓冲可能经过其他客户端数据，不能保存原始载荷。
- nftables counters 可在内核计数，但添加或删除规则属于生产防火墙变更；计数器与规则生命周期、作用域和原子读取须专门设计。
- PCAP 离线分析可重放验证，但常规 PCAP 会保存应用载荷和潜在凭据，不适合作为默认生产方案。仅用合成数据做离线异常测试。

## Ubuntu 隔离真实流量测试

独立 Docker network namespace/veth、独立文件路径、单个自建 HTTP 源站；测试客户端下载 1,048,576 字节的合成文件，观察点为服务端 veth，客户端 IP `10.77.0.2`、MAC `02:00:00:00:00:02`。一次实际运行输出上行 IP 字节 7,129、下行 IP 字节 1,055,745、socket 丢包 0、流表超限丢弃 0；可见 IP 层字节大于文件大小，不可当作媒体内容大小。另一次同条件 6.03 秒测试中，GNU time 报告 observer CPU 0%（整数取整，不能解读为零开销）、最大 RSS 3,840 KiB；不代表持续负载或 Pi 性能。结果仅验证该隔离场景的双向捕获，不证明 Tesla、Wi-Fi AP、IPv6、UDP 或 Pi 3B 生产计数准确。IPv6/UDP 元数据解析另有单元测试，不是端到端测试。

隔离回归入口：`scripts/test-media-isolated.sh` 使用临时 Docker 容器、独立 mount/network namespace 和 veth。包括一个 TCP 长连接跨三个阶段，以及一个 MAC 对应两个 IPv6 单播地址的双向 UDP；只验证这些场景，不证明生产 Wi-Fi 驱动或 Pi 性能。Pi 3B ARM64 独立 namespace 重测一个 TCP 长连接跨三个阶段，观察到每阶段下行分别 16,600、16,540、16,540 IP 字节，内核丢包 0；结束温度 51.5°C、`throttled=0x0`，生产服务仍 active。首次运行因隔离脚本硬编码的 bind 目标不存在而失败，改为从私有目录传入 OBSERVER 后重测通过并清理；该测试没有 CPU/RSS 时间序列，不能作为性能验收。显式 `-include-ipv6` 才按真实链路 MAC 发现 IPv6 单播地址，地址按五元组分开统计，MAC 观察不等于身份认证。

尚未完成：逐秒资源监控和超限自动停止、内核时间戳排队与 finish 边界验收、实时输出、受控的三次真实播放、阶段性 CSV/JSON/Markdown 报告、音频 CDN 证据与置信度、HTTP Range/ETag 缓存实验、CPU/RSS 与 Pi 3B 资源实测。`scripts/check-media-experiment-ready.sh` 会将尚未执行的必要项目标记 NOT_RUN 并返回非零。**目前不能安全开展用户要求的生产实验**。不得启用 production conntrack accounting 或更改任何防火墙/网络策略。
