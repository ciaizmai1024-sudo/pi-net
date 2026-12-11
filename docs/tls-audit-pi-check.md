# Pi 3B 测试前检查与构建记录

本轮为开发和隔离测试，不是生产部署。2026-12-11（设备当地时间）只读检查：uptime 4h52m，load 0.36/0.41/0.37，`throttled=0x0`，温度 49.4°C，内存 available 626 MiB，根分区可用 51 GiB。生产 domain filter、tailscaled、hysteria-client 和 hysteria-dns 为 active。默认路由当时经 wlan1，不能由此推断 4G 已恢复；不得依赖历史接口作为当前出口。

基线提交 `1fd0b3f37a8198e3d9755cc202eccd4d4aad3974`，UTC 构建时间 2026-12-11T04:15:46Z；Go 1.27.4 linux/amd64、CGO 关闭、GOOS=linux、GOARCH=arm64，Node v22.23.2，Vite 6.4.6 前端构建成功。静态 ARM64 测试二进制 SHA-256：`99c74bec6625f56c096634d2476521d71f9833632bb977704fcdcad6f6f2d6a1`。

上传独立 `/tmp/pinet-audit-test.6CuZAjpP` 时传输在 120 秒内未完成；远端目录只出现不完整 gzip，测试实例未启动。随后确认四个生产服务仍 active，温度 49.4°C、`throttled=0x0`，并仅清理了上述本次独立临时目录。故本次没有新版本 ARM64 的连接、CPU、内存或丢包结果，不得当作硬件验收通过。
