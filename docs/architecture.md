# 架构与适配边界（初稿）

控制平面负责认证授权、API、规则、配置、审计和可视化；数据平面负责采集与受控执行。核心定义领域模型和能力接口，系统访问只通过 adapter；不在业务代码中执行 shell。Provider 包括 Network、Interface、Client、Traffic、Connection、Capture、DNS、Firewall、Proxy、MITM、Service、Config、Storage。接口按实际用例逐步定义，避免提前冻结无法验证的抽象。能力发现明确区分不支持、权限不足和未知。

SQLite 作为本地存储，版本化迁移；除设置外可选保存每分钟主机指标，最多保留 30 天，Dashboard 支持 1h/24h/7d 历史查询。存储接口隔离后续远程集中存储，远程协议、同步和一致性尚待设计。Vue 3 + TypeScript 独立前端；开发期 API 仅本机。认证、授权、CSRF、TLS 和可信网络边界完成前不得远程部署。

抓包通过独立 adapter，优先 libpcap；隔离 CGO 和平台依赖、限制任务及磁盘配额。Hysteria2 先只读发现现有实例，不安装第二套。MITM 为外部 mitmproxy 可选 adapter，仅明确授权，默认不保存正文并脱敏。流量数据标记实际观察、关联推断或未知，不能声称解密不可见内容。

防火墙计划使用独立 `inet pinet` 表，需与现有 hooks、fw4 共存；变更须预检、原子事务、验证、超时回滚和审计，具体实现须以环境审计验证。规则引擎统一裁决，不同执行后端不得各自定义冲突优先级。

## 平台

- Debian：Linux 网络接口、systemd、hostapd、dnsmasq、nftables、conntrack adapters。
- OpenWrt/ImmortalWRT：netifd、UCI、ubus、procd、fw4/nftables adapters；不能假设 systemd 或 Debian 路径，也不能绕过 fw4 生命周期。
- 核心、API、规则、前端和模型不依赖具体系统服务。ARM64、ARMv7、AMD64 及低内存约束需分别验证；libpcap 可选构建，不妨碍纯 Go 核心。

系统历史仅在显式配置本地 SQLite (`-db`) 时启动采样与 API；首次采样前 CPU 百分比为空。当前已增加只读 Linux 系统资源 API（`GET /api/system`）：读取 hostname、OS/架构、CPU 累计计数、MemAvailable、根文件系统容量、CPU thermal zone 温度；在 Raspberry Pi 上可选调用固定路径 `/usr/bin/vcgencmd measure_volts core` 读取固件报告的 CPU 核心电压，命令缺失或失败时报告 null。系统快照缓存 5 秒，避免重复启动子进程；Vue 每 5 秒刷新并差分估算 CPU 使用率，展示温度/核心电压图标、颜色状态和动态指示，以及内存/磁盘。电源输入电压目前只能读取 regulator 名称 `5v0` 的配置标称 `microvolts`，明确标为非实测；通过 `vcgencmd get_throttled` 每 5 秒缓存检查当前欠压和历史欠压标志。欠压标志是固件检测状态而非精密电压值。核心电压不是 5V 输入电源测量；传感器不支持时不编造读数。首次 CPU 采样只显示“采样中”。AP 客户端 adapter 可按显式提供的 hostapd_cli 绝对路径、控制目录、AP 接口调用只读 `all_sta`，超时 2 秒、输出最多 1 MiB，MAC/RSSI/连接时间/hostapd 字节计数对外提供；可选 dnsmasq IPv4 租约文件仅用于按 MAC 补充仍在线 AP 站点的 IPv4/主机名；忽略已过期租约。Linux 可选读取同一 AP 接口的 IPv6 NDP 邻居条目并按 MAC 关联，状态区分已观测、无条目和采集不可用；没有邻居项的静态/休眠设备 IPv6 不可见，映射属于关联而非身份认证。租约文件限制 4 MiB，错误项跳过；路径须显式配置，服务账户需只读权限。`GET /api/clients` 只有显式配置时开放，缓存 2 秒；Vue 每 5 秒差分估算 hostapd RX/TX 字节计数的客户端上/下行速率，计数重置、设备重连或缺少字段时显示采样中。该值是轮询窗口平均速率，不是逐包测量。DNS 查询采集为显式 `-dns-capture-interface IFACE` opt-in：Linux AF_PACKET socket + 内核 cBPF 仅放行选中接口 UDP/53，解析 UDP/53 查询及其响应元数据（客户端 MAC/IP/端口、resolver、域名/qtype、响应码、答案数量、往返耗时）；以 DNS ID、客户端地址/端口和 resolver 地址在内存关联，环形缓存最多 1000 条问题，不保存包体或 DNS 答案内容、不落盘。需要 CAP_NET_RAW；支持 IPv4/IPv6 基础 UDP，无 VLAN、IPv6 extension header、TCP/53、DoT/DoH。DNS `available` 能力只在 packet socket、接口绑定与 BPF 初始化成功且采集仍运行时报告；配置存在但启动失败会保持 unavailable。查询元数据对授权 API 网段可见。`GET /api/connections` 使用纯 Go conntrack netlink dump，只做读取，不 reset counters、不修改 flow；以当前在线 AP 客户端按 MAC 关联的 DHCP IPv4 和 NDP IPv6 源地址过滤，避免把未关联设备的连接冒认为 AP 设备连接；没有活动租约/邻居项的地址不可见。输出源/目标 IP/端口、协议、内核 TCP 状态、双向累计字节及 NAT 标志；Vue 根据相邻快照估算每条 flow 速率，并展示最近 5 分钟 CPU/温度/核心电压 bounded sparkline；仅对单问题 DNS 响应，可选用同客户端 DNS A/AAAA 回答 IP 与 conntrack 目标地址做不超过 30 分钟且不超过记录 TTL 的短时关联，标记为 `dns_answer_association`；同客户端同 IP 在有效 TTL 窗口内关联多个域名时会抑制展示；CDN/共享 IP、并行查询及应用本地缓存仍可能导致漏报或歧义，这不是 SNI/TLS/HTTP 实测域名。需要 root/CAP_NET_ADMIN 权限，缓存 2 秒，内核权限/支持缺失时返回 503。另有网卡枚举和 `/proc/net/dev` 字节计数 API（`GET /api/interfaces`）及 Dashboard 能力状态；Vue 显示接口地址与累计收发字节。前端每 5 秒轮询快照计算近似速率，API 最多每 2 秒采集一次；速率依赖两次内核累计计数差，重置/计数器回绕时等待下一样本。这不等于逐包测量，也不能归属 AP 客户端。接口地址/硬件地址属于敏感本机元数据。HTTP API 有 120 req/min/source-IP 进程内限流以减轻快照压力；它不是认证。默认开发监听只绑定 loopback；Pi 临时测试可显式绑定经审计的具体 LAN/AP 地址并配置 CIDR 源限制，不能绑定 `0.0.0.0`。接口元数据对获准网段可见。其余架构是设计，不代表已完成能力。目标目录按功能逐步引入 `cmd/`、`internal/`、`adapters/`、`frontend/`、`deployments/`、`tests/` 与 `docs/`。
