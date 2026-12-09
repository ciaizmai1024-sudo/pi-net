# 冻结版本 V0.1（2026-12-09 现网 DNS 域名白名单）

标签：`v0.1-dns-allowlist`（对应提交 `bfac0ec`）。此后不再改动该分支功能，除非修复阻断性问题。

## 树莓派上的部署工件（sha256 前 16 位）

| 文件 | 摘要 |
|---|---|
| `/usr/local/bin/pinet-mac-enforce-ui`（当前运行的 ARM64 程序） | `33fb53ef3e617437` |
| `/usr/local/sbin/pinet-domain-filter-start`（含 dns-enforce 开关块） | `2c3b9a3130f4ac30` |
| `/usr/local/sbin/pinet-dns-watchdog` | `67b8838df80e99de` |
| `/usr/local/sbin/pinet-dns-disable` | `4c5edb08c2b729ff` |
| `/var/lib/pinet/policy.json`（`allowlist`，46 条域名规则） | `eeb2b0b8c6e5f500` |
| `/var/lib/pinet/hostapd_macaddr_acl`（值为 `0`，AP 开放） | `9a271f2a916b0b6e` |

旧版本与原始配置备份在 `/root/pinet-backup-20261209-224810/`
（含 `pinet-mac-enforce-ui.pre-v01`、原启动脚本、原策略、`iptables.v4/v6`、`nft-ruleset.txt`、`SHA256SUMS`）。

## 重启后应发生什么（尚未实测重启）

已启用（`systemctl is-enabled` 全部为 `enabled`）：
`pi-ap.service`、`pinet-domain-filter.service`、`pinet-dns-watchdog.timer`、`tailscaled.service`。

启动链：

1. `pi-ap` 重建 AP：`wlan0` `100.64.66.1/24`，并 `ip address replace 172.20.10.2/28 dev wlan1`。
2. `pinet-domain-filter.service` 通过 `Requires=pi-ap` 启动；启动脚本最多等待 90 秒确认
   `wlan0` 的 AP 地址与 `wlan1` 的 `172.20.10.2/28` 别名存在，否则退出 1；因 `Restart=on-failure`
   + `RestartSec=5s` 会持续重试，直到 AP 就绪。
3. 若 `/var/lib/pinet/dns-enforce` 存在，进程监听 `100.64.66.1:15353` 并重新插入仅针对
   `wlan0` + `100.64.66.67/32` 的 UDP/TCP 53 重定向规则。该规则**不写入持久化防火墙**
   （无 netfilter-persistent），由 PiNet 在启动时重新创建。
4. 看门狗定时器每 30 秒检查一次，15353 无监听时删除带自身注释的规则。

## 重启相关的已知缺口（重要，勿当作已保证）

- 从开机到 PiNet 启动完成之间，车机 DNS 走 dnsmasq，**白名单不生效**（无过滤窗口）。
- 若 `wlan1` 别名在 90 秒内未就绪，PiNet 不会启动（Web 页面与过滤都没有），只会重试。
- 允许的域名解析依赖上游 DNS 与默认出口（当前 `eth1`）；出口未就绪时对车机返回 SERVFAIL，
  而不是回退到 dnsmasq。
- 尚未在真实重启中验证以上链路；如需确认可安排一次受控重启（会短暂中断 AP、SSH/Tailscale）。

## 回滚到冻结前状态

```
sudo cp -a /root/pinet-backup-20261209-224810/pinet-mac-enforce-ui.pre-v01 /usr/local/bin/pinet-mac-enforce-ui.new
sudo mv -f /usr/local/bin/pinet-mac-enforce-ui.new /usr/local/bin/pinet-mac-enforce-ui
sudo rm -f /var/lib/pinet/dns-enforce
sudo systemctl restart pinet-domain-filter.service
```
