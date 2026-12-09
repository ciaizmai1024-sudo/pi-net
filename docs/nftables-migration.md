# nftables DNS 过滤迁移（实验性，默认未启用）

主程序可通过 `-enforce-domains -firewall-backend nft` 显式选择实验性的 IPv4 DNS 重定向实现；这不是网络出口白名单，不应在生产环境启用。现有实现尚未检测与其他 NAT 规则的冲突，也没有 IPv6 DNS listener、崩溃恢复或出口访问控制。域名答案授权回调尚未连接到 nftables 动态集合。

目标是 AP 客户端可关联、通过 DNS 域名白名单过滤；这不是设备 MAC 白名单，也不能阻止 DoH/DoT、直连 IP 或已缓存的结果。`examples/domain-allowlist.json` 只是示例，不得覆盖现有策略文件。

## 安全边界

- 保留 Tailscale 的反伪造规则以及其他程序的规则；不能 flush 整个 ruleset 或删除其他程序拥有的表。
- `inet pinet` 表及其 base chain 的 hook priority 与现有规则之间可能产生冲突，创建之前必须检测冲突，不能假定另一个 NAT base chain 不存在。OpenWrt fw4 的 reload 会影响生命周期，需独立适配和集成测试。
- 仅允许显式 AP 接口和源网段。IPv6 必须提供明确 IPv6 网段及可用 listener；不能只重定向 IPv4 后声称已控制 IPv6。
- listener 必须先启动并从 AP 客户端验证 UDP/TCP DNS 后，再开启重定向；关停顺序相反。Pi 当前的 DNS proxy 端到端行为未验证，不能直接启用重定向。
- 禁止因重启、并发启动、失败回滚或旧进程退出而删除其他实例或其他软件的规则。规则所有权不能仅靠进程内 bool 或固定 comment 声称成立。
- 防火墙规则采用 nft 单次 batch 事务提交；失败应保持先前状态。重复启动、冲突、意外退出及服务恢复都需要测试。
- 网页策略修改仍限制 loopback；通过 SSH 隧道操作。现有网络 ACL 不等于身份认证。

## 验收

在隔离网络命名空间运行真实 nft 集成测试，覆盖 IPv4/IPv6 TCP/UDP、既存规则不变、故障注入、并发及重启恢复。之后在 Pi 上保留 SSH/Tailscale 回滚通道，真实 AP 客户端验证允许域名可解析、未列域名返回 NXDOMAIN，验证普通上网及 AP 管理访问，才能报告生效。
