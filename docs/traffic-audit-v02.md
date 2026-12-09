# V0.2 流量审计开发记录（阶段 A/B 进行中）

此版本目前不是完整的 Surge 审计平台。当前已有的 `/api/connections` 是 Linux conntrack 的活动连接快照；DNS 与地址关联是有 TTL 的同客户端推断，不是 TLS SNI 或应用层确认。未实现连接历史数据库、HTTP Host、TLS ClientHello/SNI、告警或排行，不得把网页当前连接表当作完整流量审计。

## 本轮实现：conntrack 字节/包计数显式启用

- 新 CLI：`-conntrack-accounting`。Linux opt-in 地将当前 network namespace 的 `net.netfilter.nf_conntrack_acct` 设为 1，记录启动前设置，PiNet 关闭时仅在值仍为 1 时恢复原值。默认关闭，不改变转发规则。
- conntrack API 增加 `upload_packets`、`download_packets`、`byte_counters_available`。计数不可用时 Web 显示“内核未启用计数”，不再将 0 伪装成实际流量/速度。
- conntrack bytes 是内核 conntrack 的双向 IP 层计数（包含网络协议头及可能重传流量），不是应用层有效下载字节；要归因文件大小需 HTTP Content-Length/Range 等另行证据。
- counters 需要在流创建前开启；既有连接不会补齐历史字节。此功能没有在生产 Pi 上开启。

## 本轮隔离数据包验证

在 Raspberry Pi 真实内核的隔离 network namespace/veth 中：

1. 仅在 disposable namespace 设置 conntrack accounting。
2. veth 客户端发送 100000 字节 TCP 数据，服务端回显。
3. 内核 conntrack 真实记录：原方向 `packets=11 bytes=100668`，回复方向 `packets=6 bytes=7572`。

测试仅验证内核 accounting 与 Conntrack 工具读取，不是 PiNet API 全流程验证。该 namespace 的 INPUT 使用了 conntrack 状态规则，启用 conntrack 跟踪后才出现 flow 记录；清理由 namespace 退出完成。生产接口、sysctl、规则未变。

## 现网观察边界

Pi 当前 `nf_conntrack_acct=0`，所以现有连接 API 的 upload/download 字节为 0，旧 UI 曾对这些 0 做轮询速率显示，现已改为明确显示计数未启用。开启需显式通过启动参数测试；不应仅为显示数据而默默改变生产内核设置。

已观测的 wlan0、eth1 累计接口字节属于各自接口层计数。跨接口求和会对转发流量重复计数；不能当作 AP 客户端流量总和。

## 下一阶段未完成

- opt-in 连接字节 accounting 与完整主程序的隔离 API 验证。
- Flow ID、连接历史/关闭事件与 SQLite 持久化、采样速率语义。
- TCP/UDP/AP 与本机双栈覆盖和 NAT 去重。
- HTTP Host/Path（敏感头脱敏）、TLS SNI/ALPN 被动解析。
- 多候选 DNS 关联与来源/可信度、精确策略命中规则审计。
- 阈值告警、客户端/域名/IP 流量排行与 Web 审计交互。
- Pi 生产被动计数启用需单独评估性能、确认 sysctl scope 和回滚后执行；未实施。
- PCAP、QUIC Initial、ASN、ImmortalWRT 移植。
