# 浏览器渲染验收

两条无界面 Chromium 验收链路，都用一次性 Docker 容器 + 独立 mount/net namespace，
真实进程 + 真实抓包，不用假数据：

```sh
scripts/test-web-render.sh          # HTTP 审计面板（pinet 进程）
scripts/test-media-web-render.sh    # 媒体实验面板（pinet-media 进程）
```

两者共同要求：Alpine 容器内安装 `chromium font-noto-cjk font-noto-emoji`
（缺 CJK 字体时中文全部渲染成空白，DOM 断言仍会通过而截图不可读）；不使用
`--virtual-time-budget` 之外的猜测；截图落在 `docs/screenshots/`。

## HTTP 审计面板

`tests/integration/web-render.sh` 在 netns + veth 上抓真实 HTTP 流量，抓取时
用普通加载 + 重试直到 DOM 出现被采集到的域名。`--virtual-time-budget` 曾让
Chromium 在 SPA 取到数据前就结束，因此不能对该面板使用。

## 媒体实验面板

`tests/integration/media-web-render.sh` 额外做了三件事：DNS/TLS 证据由
`tests/integration/media-fake-services.py` 顶替（含每条应答的 TTL 与 ECH 外层名
两种解析状态），阶段由 `pinet-media-mark` 真实标记，报告文件由实验进程写盘后再断言。

该面板的抓取策略与 HTTP 审计面板不同：普通加载总是在实验 API 应答前就 dump，
脚本按 普通加载 → `--virtual-time-budget=8000` → `--timeout=8000` → 更长预算
的顺序尝试，并把真正生效的参数打印为 `dom_ready_after=N flags=[...]`。
读取 DOM 就绪信号用的是"HTTP Host 头（直接观测）"这一仅渲染后存在的标签；
单独用域名做就绪判断会被无关的输入框占位符骗过（脚本注释里记了这点）。

断言覆盖：七个阶段（含 `idle` 与 `finished`）、`http_host_header` 归因加共享地址
标注、`etag_reused` 候选跨 `play_start`/`repeat_start`、`content_range_overlap`
候选、阶段字节分层列、五层丢包卡片、温度/AF_PACKET 等不可用读数显示为"不可用"、
报告目录里 `report.md`、`report.json`、`timeline.json`、`samples.jsonl`、
`CHECKSUMS.txt` 五个文件都存在。

`PACKET_STATISTICS` 是否存在取决于内核：Pi 3B 的 6.18.65+rpt-rpi-v8 不提供，
容器宿主内核通常提供。脚本打印该可用性而不假设某一侧，两种情况都必须以"可用/
不可用"如实呈现，不能按 0 处理。

产物：`docs/screenshots/pinet-http-dashboard.png`、
`docs/screenshots/pinet-http-audit-panel.png`、
`docs/screenshots/pinet-media-experiment-panel.png`。
媒体实验的 `media-report/` 目录是一次性测试输出，不进版本库；容器写出的文件属主
是 root，脚本在退出陷阱里 `chmod -R 777` 以便主机用户重跑时无需手工清理。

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
