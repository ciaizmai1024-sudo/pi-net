# V0.1：DNS 域名白名单（现网已启用）

范围：只过滤 DNS 查询，不是网络出口白名单。

## 现网配置（Raspberry Pi 3B）

- 服务：`pinet-domain-filter.service`，由 `/usr/local/sbin/pinet-domain-filter-start` 启动。
- 开关：文件 `/var/lib/pinet/dns-enforce` 存在时，启动脚本追加
  `-enforce-domains -domain-filter-address 100.64.66.1:15353 -domain-filter-cidr 100.64.66.0/24
  -domain-filter-client-ip <client> -domain-filter-upstream ...`；删除该文件并重启服务即关闭。
- 重定向：iptables/nft 兼容的 `nat` PREROUTING 规则，仅匹配 AP 接口与单个客户端 `/32`，
  UDP 与 TCP 的 53 端口重定向到 `15353`；规则带 `pinet-domain-filter-{udp,tcp}` 注释。
- 域名策略：`/var/lib/pinet/policy.json` 的 `domain_mode`（当前 `allowlist`）与 `domain_rules`，
  通过 Web 页面（SSH 隧道 `ssh -L 18081:127.0.0.1:18080 root@<pi>` → `http://127.0.0.1:18081`）
  保存后立即对新 DNS 请求生效。2026-12-10 将 exact 改为只匹配完整主机名（无 `*` 不放行子域）；需要子域时必须显式 wildcard。
- 决策日志：`journalctl -u pinet-domain-filter.service | grep "DNS decision"` 给出允许与阻断记录。

## 回滚

- 正常停止/重启服务：进程退出前移除自身规则，DNS 回到 dnsmasq。
- 立即关闭：`/usr/local/sbin/pinet-dns-disable`（删除规则 + 删除开关文件 + 重启服务）。
- 崩溃兜底：`pinet-dns-watchdog.timer`（30 秒）在 15353 无监听时删除带自身注释的规则；
  规则存在性由 `iptables-save` 精确匹配判断，不使用 `iptables -C` 退出码。

## 已验证（2026-12-09，真实车机）

- 车主在车机上确认：`www.baidu.com` 打不开，白名单内服务可用。
- UDP 重定向计数 78 包；允许 `nav-prd-maps.tesla.cn`、`tesla.cn`、`www.tesla.cn`、
  `assets-tcl.tesla.com`、`*.vn.cloud.tesla.cn`（`str02-prd`、`telemetry-prd`）、
  `iot102/iot202.music.126.net`、`openapi.music.163.com`、`858144.xyz`；
  阻断 `www.baidu.com`(19)、`baidu.com`(16)、`gw.tai.qq.com`(8)、`www.douyin.com`(6)、
  `google.com`(3)、`longcloud/shortcloud.weixin.com`（NXDOMAIN）。
- 早前抽样：`iot202.music.126.net`、`858144.xyz` 允许；`www.baidu.com`、`www.douyin.com`、
  `google.com`、`gw.tai.qq.com`、`longcloud.weixin.com` 阻断。
- 其他客户端不受影响：iPhone `100.64.66.174` 仍有 53 端口会话与大量 443/80 连接。
- 隔离命名空间测试：白名单域名 NOERROR、非白名单 NXDOMAIN、第二个客户端未被重定向；
  回滚脚本在隔离环境删除自身 UDP/TCP 规则并保留其他服务规则，重复执行安全。

## 未覆盖

- 直接 IP 访问、已缓存 DNS、DoH/DoT/QUIC、ECH 仍可绕过 DNS 过滤。
- 共享 CDN IP 上的其他域名无法在 IP 层区分（出口控制属于 V0.2，未实现）。
- 2026-12-10 发现高流量 IPv4 TCP 流 `100.64.66.67:55166 → 36.150.244.216:80`，5 秒抓包约 3.5 MB；精确删除该流。该 endpoint 还有独立 TCP/443 会话，随后按车主要求移除车机至 `36.150.244.216` 的现有 conntrack flows。
