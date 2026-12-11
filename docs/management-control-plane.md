# 统一管理控制面：开发状态

本阶段是**未部署的只读适配基础**，不是已认证的统一管理界面。现有生产 DNS 和 TLS 进程、数据库和采集范围均不改变。新增路由仅接受直接 TCP loopback 客户端；没有用户身份认证，远程只能经受保护的 SSH 隧道访问。不得因 CIDR、回环或限速而声称已认证，也不得扩大生产监听。

开发实例可通过 `-management-dns-origin http://127.0.0.1:18080` 和 `-management-tls-origin http://127.0.0.1:18081` 显式配置现有服务；默认均未配置。只接受字面 loopback HTTP origin，不跟随重定向或环境代理，每次请求限时 2 秒，响应最多 1 MiB，路径使用固定白名单。不会启动 DNS/TLS 采集器、复制数据库或写入数据源。

`GET /api/management/sources` 并发检查数据源；当前可读取 system snapshot、network interfaces、DNS queries、TLS stats/flows/domains。服务资源监控明确返回 `not_implemented`。未配置、服务不可连接和数据接口不可用分别标记 `not_configured`、`service_offline`、`data_unavailable`；系统还未能区分源服务内部功能未启用和接口临时故障。每次探测的 `updated_at` 是本次成功读取的时间，不代表源记录采集时间。单独数据源失败不阻断其他源。

Ubuntu Docker 独立 network namespace/veth 中，完整开发程序通过 DNS AF_PACKET 收到合成 `dns-test.example` 查询，并经 TLS AF_PACKET→SQLite 收到真实测试 TLS ClientHello `audit.example`；另一个管理实例经各自的 loopback HTTP 只读返回 DNS 和 TLS 记录。最初该试验中 network 适配器返回 `data_unavailable`：容器挂载的 sysfs 与隔离网络命名空间不匹配。现将默认接口枚举改为 Go `net.Interfaces`（Linux 使用 netlink），计数读取当前命名空间 `/proc/net/dev`；缺少计数时明确报错，不伪造零值。修复后 Ubuntu 相同隔离测试中的 network 状态为 available；Pi 3B ARM64 的独立 namespace/veth 也经管理 API 正确返回 `lo` 和测试接口 `pg0` 的地址、状态和字节计数。该测试未验证默认路由读取或生产系统部署。

待完成：统一认证及 CLI、会话/CSRF、Vue 侧边栏及多页面、可筛选分页的跨服务查询、服务独立资源监控、数据源故障与浏览器截图、Pi 性能和部署回滚。尚未完成旧 RC 验收；禁止部署或创建 RC 标记。
