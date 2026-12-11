# V0.4 HTTP Audit 开发状态：未完成

此版本**没有 HTTP 抓包入口**。TLS 默认配置不变；没有启用 HTTP Capture、QUIC Capture、生产代理或车辆采集。本次不能提供真实采集 SQLite 记录、真实采集 UI 截图或 Pi 性能数据。不得将 `/api/http/stats` 的 `capture_configured=false` 和空表解释为没有 HTTP 流量。

## TCP 重传历史缓存（开发原语）

每个方向可单独配置固定环形已消费缓存（`history`，默认 0 即禁用）。重传分类为 duplicate（环形内逐字节完全一致）、overlap conflict（环形内不一致，立即废弃该流）或 unverifiable（序列已滑出环形范围）。无法验证的重传不会被当作冲突，也不会重新交给 HTTP 解析。环形偏移支持序列号回绕。统计包括 retransmissions、duplicate、unverifiable、overlap_conflicts、out_of_order_segments，以及管理层的 stream_resets、stream_timeouts、flow_limit_rejections。单流及全局内存预算按 `flows × 2 × (window×2 + history)` 校验，不包括 Go 对象、map、回调和临时包内存；这些未计入部分必须视为额外开销。测试为合成字节单元及 fuzz 测试，仍不是真实网络报文验收。

已有的 TLS `FlowManager` 是单向 ClientHello 前缀处理器，不能直接处理双向 HTTP。新增未接入采集的 `TCPStream` / `TCPDuplexManager` 和 `HTTPStream` 开发原语：测试中支持有界滑动窗口、已缓冲重叠冲突拒绝、重传去重、FIN 半关闭、请求队列、HEAD、Range/206、304 和 chunked 正文跳过。乱序区在内存中暂存并在释放时清零。现在仅有合成字节单元测试，尚未接入 AF_PACKET、异步队列或 SQLite，不应用于生产。

已增加脱敏 HTTP 事件结构、事务型 SQLite 表和查询，以及调用实际数据库的 loopback-only 查询 API、开发中 Web 面板。`path_class` 仅是路径后缀提示，不证明内容类型。`actual_tcp_payload_bytes_observed: null` 表示不可用；此值不是文件大小。单元测试中的事件为合成数据，不是网络采集结果。

**安全和升级：**现有项目没有用户认证。HTTP API 与现有 TLS API 一样只接受 loopback，对远端需要 SSH 隧道；这不等于认证。绝不对生产网络开放新 API。本开发版 SQLite 模式升级至 user_version 4，旧版程序可能拒绝打开该库；未经备份、独立数据库验证及单独授权不得部署，回滚不能假设旧二进制可直接打开已升级的数据库。异步 HTTP 写入队列、容量上限、Key 安全管理及持久化保留保护尚未实现。

验收：

- PASS：合成 HTTP 元数据、TCP 重组及 HTTP 流组合单元测试；真实临时 SQLite 表的合成事件插入/筛选/事务回滚和 loopback API 单元测试。
- NOT_RUN：AF_PACKET HTTP 数据链路、Keep-Alive/HEAD/chunked/中断隔离端到端、真实采集 Web 截图。
- NOT_RUN：Pi 3B 上的 CPU/RSS/丢包/队列/SQLite 时延、生产部署及回滚验收。
- NOT_RUN：TLS/HTTP/QUIC 统一 Traffic Engine、异步 HTTP 事件队列、稳定本机 HMAC 密钥管理及用户认证。
