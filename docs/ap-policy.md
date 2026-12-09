# AP 客户端策略（当前仅 dry-run）

## 现状与边界

`-policy-file /absolute/path/policy.json` 在进程启动时加载策略，文件必须为常规文件且权限不得允许 group/other 读取（建议 `0600`），最大 1 MiB。未知字段、重复 MAC、非法 MAC/模式或操作会导致启动失败。`GET /api/policy/preview` 和 Dashboard 只展示决策结果，返回 `enforced: false` / `dry_run_only`。

策略**不会**修改 hostapd、nftables、路由或 DNS，也不会禁止当前客户端连接；目前没有在线编辑表单。修改文件需重启进程使其重载。真实执行尚未实现，不能把预览显示的“拒绝/阻断”当成设备已执行。

## JSON 示例

```json
{
  "ap_mode": "allowlist",
  "rules": [
    {"mac": "02:00:00:00:00:01", "access": "allow", "block_internet": false},
    {"mac": "02:00:00:00:00:02", "access": "allow", "block_internet": true},
    {"mac": "02:00:00:00:00:03", "access": "deny", "block_internet": false}
  ]
}
```

`ap_mode` 可为 `open` 或 `allowlist`：

- `open`：未列出的客户端默认允许 AP 接入；`access: deny` 是黑名单，`access: allow` 显式允许。
- `allowlist`：未明确 `access: allow` 的客户端默认拒绝 AP 接入；`access: deny` 仍显式拒绝。
- `block_internet: true` 表示希望阻断该客户端的 WAN 出口，同时保留允许的 AP 接入。将来执行层必须精确区分 WAN 与本地 LAN，否则会错误阻断内网访问。

策略按 MAC 匹配。客户端 MAC 随机化或更换会使规则失配；MAC 不是强身份凭据。Allowlist 默认拒绝存在把管理终端锁在 AP 外的风险。真实 enforcement 前仍需单独设计 dry-run diff、事务/回滚、IPv4/IPv6 一致性、LAN/WAN 识别和故障保护；不得直接清空或重写设备防火墙规则。
