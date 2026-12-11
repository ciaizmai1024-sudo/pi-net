# Web 面板浏览器渲染验收（HTTP Audit V0.4）

生成方式：`scripts/test-web-render.sh`（临时 Docker 容器 + `unshare -m -n` 独立挂载与网络命名空间 + veth 对 `wg0`/`wc0`）。容器内先跑真实采集（AF_PACKET → TCP 重组 → HTTP 解析 → SQLite），再用无头 Chromium 158（Alpine，含 `font-noto-cjk` 中文字体）加载内嵌前端并截图，同时 `--dump-dom` 校验渲染结果里确实出现采集到的数据。

命令：

```sh
scripts/test-web-render.sh          # 产物写入 docs/screenshots/
```

工件（`docs/screenshots/`）：

- `pinet-http-dashboard.png`（1500×2600）：系统概览、持久化资源历史、主机资源、TLS 审计、HTTP 审计、网络接口六个面板的整体渲染。
- `pinet-http-audit-panel.png`（1500×4200）：HTTP 审计面板到交易表格的完整截图。

截图中可见的真实采集状态（同一容器内的合成 HTTP 流量，非车辆数据）：

- 采集状态行：`采集：运行中 · 接口 wg0 · 客户端 10.79.0.2 · 端口 18086 · 保留 7 天 · 队列上限 1024 · 批量 128`。
- 卡片：持久化交易/关联/不完整 `126 / 122 / 2`；解析请求/响应 `126 / 124`；队列深度/最大/丢弃 `0 / 1 / 0`；SQLite 失败/批次数 `0 / 6`；内核丢包/非 HTTP 包 `30 / 5`；TCP 重传/重复/无法验证 `2 / 2 / 0`；跟踪流/流表拒绝 `0 / 0`；SQLite 写入延迟 P50/P95/P99 `1.9 / 2.2 / 2.7 ms（last 4096 batches）`。
- 过滤器：Host、客户端 IP、只看采集客户端、方法、状态码、资源类别、仅 Range、开始/结束时间，以及分页 `第 1 页 · 共 126 条`。
- 交易表列：时间、客户端 IP / MAC、Host、方法 / 状态、关联（示例行显示“请求响应已关联”）、Range / Content-Range、声明长度、观测 TCP payload 字节、类型 / 缓存、类别（后缀提示）。
- 面板底部说明明确写出：仅明文 HTTP/1 已解析，HTTPS/ECH/QUIC 内容不可见，重传统计是观测候选而非网络质量结论，缺失数据显示 `不可用` 而不是 0。

`--dump-dom` 断言（同一次渲染的 HTML，18.6 KB）：必须出现 `HTTP 审计`、`iot102.music.126.net`、`206`、`不可用`、`采集`；缺失即判定失败。另外记录的信息探针显示 `keepalive.test`、`资源类别`、`请求响应已关联`、`队列深度`、`内核丢包`、`Range / Content-Range`、`声明长度`、`观测 TCP payload 字节` 均已渲染。

已知边界：

- 页面仍只绑定 127.0.0.1，且没有用户认证；截图不代表认证已完成（面板内文字已提示“仅本机或 SSH 隧道访问，且尚无用户认证”）。
- 截图数据来自命名空间内的合成 HTTP 服务，不涉及真实车辆元数据。
- 无头 Chromium 不带 GPU/字体环境时中文会渲染成空白，因此容器必须安装 `font-noto-cjk`；`--virtual-time-budget` 会让截图在 SPA 取数前完成（表现为 0 字节输出），故脚本改为普通加载 + 重试直到 DOM 出现采集数据。
