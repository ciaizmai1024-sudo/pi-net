# AP 客户端策略（当前仅 dry-run）

## 现状与边界

`-policy-file /absolute/path/policy.json` 在进程启动时加载策略，文件必须为常规文件且权限不得允许 group/other 读取（建议 `0600`），最大 1 MiB。未知字段、重复 MAC、非法 MAC/模式或操作会导致启动失败。`GET /api/policy/preview` 和 Dashboard 展示决策结果，返回 `enforced: false` / `dry_run_only`。网页可编辑 AP 模式、MAC 规则、规则停用状态和 WAN 阻断意图；`PUT /api/policy` 校验后以同目录临时文件 + 原子 rename 保存，当前进程立即更新 dry-run 预览。文件更新权限仍须保持私有。

为避免未认证 LAN 写接口，PUT **仅允许 loopback 来源、loopback Host，并校验浏览器 Origin**；网络浏览器只读。远程管理需通过 SSH 本地端口转发，且 PiNet 必须另外显式监听 `127.0.0.1` 并将 `127.0.0.1/32` 加入 API CIDR，例如 `ssh -L 18080:127.0.0.1:18080 root@PI`。这不会开放远程 HTTP 写访问。

策略**不会**修改 hostapd、nftables、路由或 DNS，也不会禁止当前客户端连接。预览显示的“拒绝/阻断”不是设备端已经执行的限制。

## JSON 示例

```json
{
  "ap_mode": "allowlist",
  "domain_mode": "blacklist",
  "domain_rules": [
    {"domain": "social.example", "match_type": "exact", "disabled": false}
  ],
  "rules": [
    {"mac": "02:00:00:00:00:01", "access": "allow", "block_internet": false},
    {"mac": "02:00:00:00:00:02", "access": "allow", "block_internet": true},
    {"mac": "02:00:00:00:00:03", "access": "deny", "block_internet": false, "disabled": true}
  ]
}
```

客户端准入 `ap_mode` 可为 `open` 或 `allowlist`；网站域名过滤模式 `domain_mode` 默认 `blacklist`，可设为 `allowlist`。

- `open`：未列出的客户端默认允许 AP 接入；`access: deny` 是黑名单，`access: allow` 显式允许。
- `allowlist`：未明确 `access: allow` 的客户端默认拒绝 AP 接入；`access: deny` 仍显式拒绝。
- `block_internet: true` 表示希望阻断该客户端的 WAN 出口，同时保留允许的 AP 接入。
- MAC 规则的 `disabled: true` 暂停该条规则；allowlist 中被停用的 allow 条目会回到默认拒绝，open 模式中被停用的 deny 条目会回到默认允许。
- `domain_mode: blacklist` 表示仅阻断 `domain_rules` 中启用的域名；`allowlist` 表示仅允许列表中启用的域名，其余域名模拟为阻断。域名规则会匹配本域及其子域；`disabled: true` 停用该条域名规则。

网站名单对所有 AP 客户端共享。域名 `match_type` 支持：

- `exact`（默认）：域名本身及子域名，如 `example.com`。
- `wildcard`：Go `path.Match` 通配符，如 `*.example.com`、`ads?.example.net`。
- `regex`：Go RE2 正则，如 `^ads[0-9]+\\.example\\.com$`；按大小写不敏感方式匹配 DNS 主机名。

当前观测来源是 DNS 查询和由答案 IP 推断的连接域名，只能匹配 hostname/domain，**不支持完整 URL、scheme、端口、路径或 query string**。DNS/conntrack 没有提供这些 URL 部分；HTTPS 路径不可见。DoH/DoT 等也不可观测。以后若要过滤 URL，需另行实现并授权 HTTP URL 数据源；HTTPS URL 路径通常需要代理/MITM，当前没有启用。**上述 allow/deny/block 现在都只是 dry-run，不会在设备上生效。**

策略按 MAC 匹配。客户端 MAC 随机化或更换会使规则失配；MAC 不是强身份凭据。Allowlist 默认拒绝存在把管理终端锁在 AP 外的风险。真实 enforcement 前仍需单独设计 dry-run diff、事务/回滚、IPv4/IPv6 一致性、LAN/WAN 识别和故障保护；不得直接清空或重写设备防火墙规则。
