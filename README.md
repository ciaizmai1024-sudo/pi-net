# PiNet

模块化 Linux 网关监控平台（早期开发）。真实 Pi 只读审计已开始但尚未完成，详见 [环境审计](docs/phase0-audit.md)、[架构](docs/architecture.md) 和 [路线图](docs/roadmap.md)。目前仅有本机健康 API 和 Vue 开发骨架，无认证、采集或管理能力，禁止对外部署。

使用与 `usb-4g` 工作区一致的 Go 1.27.4、Node.js 及 npm。若沿用本机工具链，先执行 `export PATH="$HOME/sdk/go/bin:$PATH"`。然后：`make test lint build frontend`。开发时运行 `./bin/pinet`，另一个终端运行 `npm --prefix frontend run dev`。Vite 开发代理转发 `/api` 至本机 API。`GET /api/events` 提供仅含健康状态的 SSE 开发骨架。生产前端托管和远程访问尚未实现。

`make package`、`make deploy-pi`、`make test-pi`、`make rollback-pi` 明确返回未实现，不会接触设备。
