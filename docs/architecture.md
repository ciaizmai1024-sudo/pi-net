# 架构与适配边界（初稿）

控制平面负责认证授权、API、规则、配置、审计和可视化；数据平面负责采集与受控执行。核心定义领域模型和能力接口，系统访问只通过 adapter；不在业务代码中执行 shell。Provider 包括 Network、Interface、Client、Traffic、Connection、Capture、DNS、Firewall、Proxy、MITM、Service、Config、Storage。接口按实际用例逐步定义，避免提前冻结无法验证的抽象。能力发现明确区分不支持、权限不足和未知。

SQLite 作为本地存储，版本化迁移；存储接口隔离后续远程集中存储，远程协议、同步和一致性尚待设计。Vue 3 + TypeScript 独立前端；开发期 API 仅本机。认证、授权、CSRF、TLS 和可信网络边界完成前不得远程部署。

抓包通过独立 adapter，优先 libpcap；隔离 CGO 和平台依赖、限制任务及磁盘配额。Hysteria2 先只读发现现有实例，不安装第二套。MITM 为外部 mitmproxy 可选 adapter，仅明确授权，默认不保存正文并脱敏。流量数据标记实际观察、关联推断或未知，不能声称解密不可见内容。

防火墙计划使用独立 `inet pinet` 表，需与现有 hooks、fw4 共存；变更须预检、原子事务、验证、超时回滚和审计，具体实现须以环境审计验证。规则引擎统一裁决，不同执行后端不得各自定义冲突优先级。

## 平台

- Debian：Linux 网络接口、systemd、hostapd、dnsmasq、nftables、conntrack adapters。
- OpenWrt/ImmortalWRT：netifd、UCI、ubus、procd、fw4/nftables adapters；不能假设 systemd 或 Debian 路径，也不能绕过 fw4 生命周期。
- 核心、API、规则、前端和模型不依赖具体系统服务。ARM64、ARMv7、AMD64 及低内存约束需分别验证；libpcap 可选构建，不妨碍纯 Go 核心。

当前已增加只读 Linux 系统资源 API（`GET /api/system`）：读取 hostname、OS/架构、CPU 累计计数、MemAvailable 和根文件系统容量；Vue 每 5 秒差分估算 CPU 使用率，并展示内存/磁盘。首次 CPU 采样只显示“采样中”。另有网卡枚举和 `/proc/net/dev` 字节计数 API（`GET /api/interfaces`）及 Dashboard 能力状态；Vue 显示接口地址与累计收发字节。前端每 5 秒轮询快照计算近似速率，API 最多每 2 秒采集一次；速率依赖两次内核累计计数差，重置/计数器回绕时等待下一样本。这不等于逐包测量，也不能归属 AP 客户端。接口地址/硬件地址属于敏感本机元数据。API 仍只绑定 loopback。其余架构是设计，不代表已完成能力。目标目录按功能逐步引入 `cmd/`、`internal/`、`adapters/`、`frontend/`、`deployments/`、`tests/` 与 `docs/`。
