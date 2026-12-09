# AP 客户端策略（hostapd MAC 准入与 DNS 域名过滤可实际执行；WAN 仍为 dry-run）

## 现状与边界

`-policy-file /absolute/path/policy.json` 在进程启动时加载策略，文件必须为常规文件且权限不得允许 group/other 读取（建议 `0600`），最大 1 MiB。未知字段、重复 MAC、非法 MAC/模式或操作会导致启动失败。`GET /api/policy/preview` 和 Dashboard 展示策略状态。未启用 `-enforce-mac` / `-enforce-domains` 时对应策略是 dry-run。启用 `-enforce-mac` 后，`mac_enforced: true`，由 hostapd ACL 实际控制准入并断开不允许的已关联客户端；启用 `-enforce-domains` 后，域名规则在 AP DNS 路径执行。WAN 阻断仍未实现。网页可编辑域名/MAC 规则；loopback-only `PUT /api/policy` 先持久化并同步 hostapd ACL，失败会尝试回滚策略。

为避免未认证 LAN 写接口，PUT **仅允许 loopback 来源、loopback Host，并校验浏览器 Origin**；网络浏览器只读。远程管理需通过 SSH 本地端口转发，且 PiNet 必须另外显式监听 `127.0.0.1` 并将 `127.0.0.1/32` 加入 API CIDR，例如 `ssh -L 18080:127.0.0.1:18080 root@PI`。这不会开放远程 HTTP 写访问。

启用 `-enforce-mac` 后，PiNet 通过 hostapd control socket 设置 `macaddr_acl`、同步 accept/deny ACL，并对现有关联中不符合策略的设备执行 deauthenticate；ACL 清单同步写入私有文件，供 `pi-ap` 下次启动 hostapd 时加载。启用 `-enforce-domains` 后，PiNet 在精确 AP IP 上启动 DNS 代理，并安装仅匹配 AP 接口/CIDR + TCP/UDP 53 的可回滚 NAT redirect；允许查询转发到配置的上游，拒绝查询返回 NXDOMAIN。WAN 阻断仍为 dry-run。

## DNS enforcement 启动示例

实际过滤必须显式启用，并提供确切的 AP listener、来源接口/CIDR 和上游 resolver；不得用 `0.0.0.0` 监听：

```sh
./bin/pinet -port 18080 \
  -listen-address 127.0.0.1 -listen-address 100.64.66.1 -listen-address 100.90.178.23 \
  -allow-cidr 127.0.0.1/32 -allow-cidr 100.64.66.0/24 -allow-cidr 100.64.0.0/10 \
  -hostapd-control-dir /run/pi-ap -ap-interface wlan0 \
  -policy-file /var/lib/pinet/policy.json \
  -enforce-mac -enforce-domains -domain-filter-address 100.64.66.1:15353 \
  -domain-filter-cidr 100.64.66.0/24 \
  -domain-filter-upstream 119.29.29.29:53 -domain-filter-upstream 1.1.1.1:53
```

DNS redirect 只应用于匹配的 AP 接口和客户端 IPv4 CIDR，不会改变默认路由/NAT。确保 PiNet 进程持续运行；优雅退出会移除 redirect，进程被强制终止可能暂留规则直至重新启动/清理。当前 Pi 部署使用 transient systemd unit，尚未设置重启持久化服务。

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

客户端准入 `ap_mode` 可为 `open` 或 `allowlist`，省略时默认 `allowlist`（未列出设备模拟为拒绝）；网站域名过滤模式 `domain_mode` 默认 `blacklist`，可设为 `allowlist`。未启用 `-enforce-mac` 时 MAC 接入决策仅 dry-run；启用后会实际拒绝未授权的新关联，并断开当前未授权关联。

- `open`：未列出的客户端默认允许 AP 接入；`access: deny` 是黑名单，`access: allow` 显式允许。
- `allowlist`：未明确 `access: allow` 的客户端默认拒绝 AP 接入；`access: deny` 仍显式拒绝。
- `block_internet: true` 表示希望阻断该客户端的 WAN 出口，同时保留允许的 AP 接入。
- MAC 规则的 `disabled: true` 暂停该条规则；allowlist 中被停用的 allow 条目会回到默认拒绝，open 模式中被停用的 deny 条目会回到默认允许。
- `domain_mode: blacklist` 表示仅阻断 `domain_rules` 中启用的域名；`allowlist` 表示仅允许列表中启用的域名，其余域名模拟为阻断。`exact` 只匹配完整主机名；`wildcard`/`regex` 按各自模式匹配。`disabled: true` 停用该条域名规则。

网站名单对所有 AP 客户端共享。启用 DNS enforcement 后名单实际作用于 AP 的 TCP/UDP 53 查询。`match_type` 支持：

- `exact`（默认）：只匹配完整主机名，如 `example.com` 不会匹配 `www.example.com`。需要匹配子域时，显式使用 `wildcard`（例如 `*.example.com`）；正则规则使用 Go RE2。
- `wildcard`：Go `path.Match` 通配符，如 `*.example.com`、`ads?.example.net`。
- `regex`：Go RE2 正则，如 `^ads[0-9]+\\.example\\.com$`；按大小写不敏感方式匹配 DNS 主机名。

实际拦截发生在 DNS 查询阶段，不是完整 URL 过滤：不能判断 scheme、端口、路径或 query string，HTTPS 路径不可见。手动配置 DoH/DoT、直接访问 IP、客户端已有 DNS/连接缓存可能绕过或延迟效果；DNS 代理不可用时不会回退到未过滤上游。MAC ACL 可通过 hostapd 实际执行（需显式启用）；WAN 阻断仍只 dry-run。

策略按 MAC 匹配。客户端 MAC 随机化或更换会使规则失配；MAC 不是强身份凭据。Allowlist 默认拒绝存在把管理终端锁在 AP 外的风险。启用 MAC enforcement 前应确认至少一个管理设备 MAC 已显式允许；hostapd ACL 与 `pi-ap` 配置文件会保持最后一次同步的准入模式。WAN/LAN 分类和 WAN 阻断仍未实现；不得直接清空或重写设备防火墙规则。
