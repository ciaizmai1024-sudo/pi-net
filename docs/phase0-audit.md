# Phase 0 环境审计（未完成）

根据用户提供的 root 用户名，通过既有 SSH 密钥及严格主机密钥检查完成部分只读审计；未修改 Pi 配置。工作目录 `/home/wubin/github/pi-net` 最初为空、不是 Git 仓库；已在本地初始化仓库。邻近目录存在其他仓库，但未发现本目录已有项目代码。

## Ubuntu

- x86_64 Linux，内核 6.8.0-142；Git 2.43.0、Node 22.23.2、npm 10.9.8、Make 4.3、nft 1.0.9。
- PATH 中无 Go、sqlite3 命令；参照 `/home/wubin/github/usb-4g/go.work`，确认现有 `/home/wubin/sdk/go/bin/go` 为 Go 1.27.4，PiNet 现使用同版本。SQLite CLI 不代表 SQLite 库不可用。
- 当前文件系统约 228G 可用；内存约 62Gi，审计时 available 约 7.2Gi。

## Pi 与真实网络：只读快照

默认 SSH 用户 wubin 身份验证失败；用户明确提供 root 后使用既有密钥成功，`id` 确认为 root。时间为设备报告的 2026-12-08，状态会变化。

- Debian 13.8 Trixie，aarch64 / dpkg arm64，内核 6.18.65+rpt-rpi-v8；四核 Cortex-A53；内存 904Mi、当时可用 744Mi，根分区 57G、可用 52G。
- wlan0 实测 AP，100.64.66.1/24；wlan1 实测 managed，172.22.22.151/24；eth0 为 172.22.22.221/24。wlan0 与 wlan1 同一无线 phy。eth0 和 wlan1 在同一上游网段，默认路由优先 wlan1，经 172.22.22.1；eth0 有 metric 100 的备用默认路由。管理 SSH 使用 eth0 地址，但不能假设返回路径或以后接口不变。
- 实测拓扑：AP 客户端 → wlan0 → IPv4 转发/NAT → wlan1 → 172.22.22.1；eth0 另接同一上游网段。此为规则推断，尚未通过客户端流量验证。IPv4 转发为 1；IPv6 转发为 0，未见 IPv6 默认路由；不可声称 IPv6 网关可用。
- NetworkManager 活跃，两个无线接口显示 unmanaged；pi-ap.service 活跃。hostapd 与 dnsmasq 独立进程存在，但对应 systemd 单元均 masked/inactive，因此不能根据单元状态判断进程状态。`iw ... station dump` 当前无关联客户端；hostapd_cli 控制接口不可连接，不能由此断言 AP 服务无故障。
- dnsmasq 监听 AP 和回环地址的 TCP/UDP 53 及 UDP 67；运行时配置 `/run/pi-ap/dnsmasq.conf` 指定 `no-resolv`，上游为 223.5.5.5 和 119.29.29.29，DHCP 池 100.64.66.10–200。宿主机 `/etc/resolv.conf` 指向 172.22.22.1，与 dnsmasq 上游不同。实际查询转发尚未测试，未替换 DNS。租约文件有两行，不代表在线。hostapd 的控制路径为 `/run/pi-ap`，查询状态 ENABLED，当前关联站点数为零。
- nft 显示 iptables-nft 管理的 `ip nat` 和 `ip filter` 表：wlan1 出口 masquerade，wlan0→wlan1 允许转发，反向允许 established/related。ip6tables-save 输出为空。未见 `inet pinet`。conntrack 命令缺失；内核计数 23 / 上限 7680（瞬时值）。
- 未见 Hysteria 进程、对应服务或可执行命令，接口列表无 hy_tun0、tailscale0，tailscaled inactive；不等于证明未安装或没有其他配置。IPv4/IPv6 policy rule 未见自定义规则。未读取可能含凭据的代理配置；其位置及历史配置待进一步确认。

## 后续只读审计计划

已使用 root 执行部分检查。后续继续分项检查 `/etc/os-release`、uname、dpkg、lscpu、free、df、`ip -br address`、`ip -4/-6 route show table all`、`ip rule`、`ip neigh`、bridge、`systemctl` 状态、进程、监听端口及 DNS 状态；权限允许时只读 `nft list ruleset`、iptables-save、conntrack 列表、hostapd 客户端和 DHCP 租约。部分工具或权限可能缺失，应标记而非推断。审计配置文件先识别路径及权限，避免收集 Hysteria 凭据、密钥和 DNS/客户端个人信息；记录必要字段并脱敏。完整报告与拓扑需通过配置来源、DHCP 租约及授权客户端实测补充，避免把未验证的推断当事实。

## 风险

生产网络未知；任何部署、抓包、代理或防火墙改动必须先分析影响并单独获批准。`inet pinet` 独立表不等于自动安全：hook 优先级、fw4 重载和既有规则均可能冲突。SSH 管理路径、IPv6、代理环路和故障回滚均未验证。当前软件不具备认证，不得对外暴露。
