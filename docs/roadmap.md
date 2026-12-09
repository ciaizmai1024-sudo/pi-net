# 路线图

0. 继续完成 Pi 只读审计、DNS 上游及实际拓扑确认；root SSH 已可用。
1. 本地工程：认证安全设计、Go API、Vue、配置、结构化日志、SQLite 迁移、SSE、插件隔离及测试；目前有本机健康检查/限额 SSE、命令行参数、JSON 日志、优雅退出、纯 Go SQLite 设置与系统历史 API 初版；认证和远程存储尚未完成。
2. 只读 Linux agent：已完成主机基本资源快照、接口/客户端速率、hostapd/DHCP 客户端关联和按 AP 租约 IP 过滤的 conntrack 快照；DNS UDP/53 请求/响应元数据关联、基于答案 IP/TTL 的短时域名推断与 IPv6 NDP/MAC 关联已实现初版；后续验证这些关联的真实设备路径、补接口 provider 容错与采集准确性验证。conntrack 已在 Pi 短测，DNS 不启用日志时不能编造查询记录。真实设备测试前先获授权并控制采集范围。
3. 连接监控与限额抓包；测量 Pi 性能和丢包。
4. 统一规则与受控执行；`internal/policy` 提供 AP MAC allowlist/blacklist、WAN 阻断及 DNS 域名模式决策。域名规则现可显式启用 DNS proxy + AP TCP/UDP 53 redirect 实际返回 NXDOMAIN；DoH/DoT、直连 IP 与已有缓存可绕过。MAC 接入可显式通过 hostapd ACL 实际执行，并已采用 ACL 文件和动态 control socket 同步；WAN 阻断仍为 dry-run，需另行设计回滚与 LAN/WAN 边界。
5. 复用现有 Hysteria2，验证防环路和故障策略。
6. 可选、授权的 mitmproxy 集成和脱敏。
7. OpenWrt/ImmortalWRT adapters、打包及设备测试。

每阶段先本地测试再交叉编译，真实环境测试不是编译成功的同义词。部署、回滚及打包命令未实现时明确失败；不得冒充成功。Git 提交需在完成可验证里程碑后记录。
