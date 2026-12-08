# PiNet

模块化 Linux 网关监控平台（早期开发）。真实 Pi 只读审计已开始但尚未完成，详见 [环境审计](docs/phase0-audit.md)、[架构](docs/architecture.md) 和 [路线图](docs/roadmap.md)。目前提供可嵌入 Go 二进制的 Vue Dashboard、健康 API、明确标示未实现功能的能力状态、只读 Linux 主机资源（含可选 CPU 温度、Raspberry Pi 核心电压与电源标称值/欠压状态）和网卡接口 API；仪表盘每 5 秒刷新动态图标/状态，并近似采样 CPU、RX/TX 速率，API 对接口快照缓存 2 秒。速率是轮询间隔的累计计数差值，不是逐包测量。另有 SQLite 设置存储基础。尚无用户认证；只读 API 仅应在显式绑定地址及 CIDR 限制下受控测试，不得扩大授权网段或用于生产。采集只覆盖运行 PiNet 的主机，不识别 AP 客户端或连接。

使用与 `usb-4g` 工作区一致的 Go 1.27.4、Node.js 及 npm。若沿用本机工具链，先执行 `export PATH="$HOME/sdk/go/bin:$PATH"`。然后：`make test lint build frontend`。开发时运行 `./bin/pinet`，另一个终端运行 `npm --prefix frontend run dev`。Vite 开发代理转发 `/api` 至本机 API。可用 `-port` 修改 API 端口（默认 8080）；Vite 开发代理当前固定使用 8080。默认只监听 127.0.0.1；网络监听需显式指定具体 IP（禁止 0.0.0.0）并为每个监听配置 `-allow-cidr`，来源不在 CIDR 中的请求返回 403。例如经审计的 Pi 上可监听 `172.22.22.221` 和 `100.64.66.1`，允许 `172.22.22.0/24` 与 `100.64.66.0/24`。这是当前只读 API 的网络访问控制，不替代身份认证或 TLS。进程处理 SIGINT/SIGTERM 并尝试优雅退出，日志为 JSON。`GET /api/events` 提供仅含健康状态的 SSE 开发骨架，每个服务实例最多 32 条并发流。可用 `./bin/pinet -db /path/to/private-dir/pinet.db` 显式初始化本地 SQLite 数据库；父目录须已存在且仅可信用户可访问。新数据库文件权限为 0600；现有文件与父目录权限由操作者负责。数据库仅用于非敏感设置，尚无凭据加密，不能存储秘密。当前 API 尚未使用设置数据库。启用 AP 客户端只读清单需显式传入 `-hostapd-control-dir /run/pi-ap -ap-interface wlan0`；不启用时能力显示未接入，不猜测 AP 接口或控制路径。配置目前仅为命令行参数，YAML 配置、正式安装和认证后的远程管理尚未实现。

`make package`、`make deploy-pi`、`make test-pi`、`make rollback-pi` 明确返回未实现，不会接触设备。
