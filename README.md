# PiNet

模块化 Linux 网关监控平台（早期开发）。真实 Pi 只读审计已开始但尚未完成，详见 [环境审计](docs/phase0-audit.md)、[架构](docs/architecture.md) 和 [路线图](docs/roadmap.md)。目前仅有本机健康 API、Vue 开发骨架和 SQLite 设置存储基础，无认证、采集或管理能力，禁止对外部署。

使用与 `usb-4g` 工作区一致的 Go 1.27.4、Node.js 及 npm。若沿用本机工具链，先执行 `export PATH="$HOME/sdk/go/bin:$PATH"`。然后：`make test lint build frontend`。开发时运行 `./bin/pinet`，另一个终端运行 `npm --prefix frontend run dev`。Vite 开发代理转发 `/api` 至本机 API。可用 `-port` 修改本机 API 端口（默认 8080）；Vite 开发代理当前固定使用 8080。进程处理 SIGINT/SIGTERM 并尝试优雅退出，日志为 JSON。`GET /api/events` 提供仅含健康状态的 SSE 开发骨架，每个服务实例最多 32 条并发流。可用 `./bin/pinet -db /path/to/private-dir/pinet.db` 显式初始化本地 SQLite 数据库；父目录须已存在且仅可信用户可访问。新数据库文件权限为 0600；现有文件与父目录权限由操作者负责。数据库仅用于非敏感设置，尚无凭据加密，不能存储秘密。当前 API 尚未使用设置数据库。配置目前仅为命令行参数，YAML 配置、生产前端托管和远程访问尚未实现。

`make package`、`make deploy-pi`、`make test-pi`、`make rollback-pi` 明确返回未实现，不会接触设备。
