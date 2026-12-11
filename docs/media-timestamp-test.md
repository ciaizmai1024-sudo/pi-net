# Media 实验时间戳：隔离测试记录

状态：**尚未满足车辆实验启动条件**。本记录只针对开发环境，不授权或启动生产采集。

观察器先尝试 `SO_TIMESTAMPNS_NEW`，失败时尝试 `SO_TIMESTAMPNS`；使用 `recvmsg` 获取的 socket ancillary `CLOCK_REALTIME` 软件时间戳与手工阶段确认时间比较。无法解析、截断或未提供时间戳的匹配包，不归入任何阶段，计入未归属字节/包数。保留用户态处理时间与内核时间的平均/最大延迟、样本数和负延迟计数；这些不是百分位数，也不等于完整网络时延。

当前检测到运行期间墙钟与单调时钟偏差超过 1 秒时停止；阶段标记出现向后跳变亦记录异常。低于阈值的跳变、空闲期间和硬件时间源行为尚未充分验证。finish 立即停止读取，未排空 socket 中在 finish 之前已到达的包；输出 `phase_finish_queue_drained=false`，不能将阶段统计当作完整精确结果。

测试：

- Go 测试通过实际 Unix datagram socket ancillary 时间戳，并通过排队后才切换阶段的 socket 测试验证旧时间戳归入旧阶段；这不是 AF_PACKET 的排队压力测试。
- Ubuntu Docker 独立 namespace/veth 中真实 TCP 长连接跨三个阶段，本次分别观察到下行 16,600 / 16,540 / 16,540 IP 字节，匹配流 1，内核丢包 0，时间戳缺失 0，延迟有效样本 21。测试入口 `scripts/test-media-isolated.sh`；另测了两次独立 HTTP 连接及两个 IPv6 地址的双向 UDP。
- `go test -race ./...`、`go vet ./...`、Linux ARM64 交叉构建通过；没有对该版本进行 Pi 3B ARM64 硬件性能测试。

完整就绪状态由 `scripts/check-media-experiment-ready.sh` 保守报告：未执行项目标记 NOT_RUN，退出非零。逐秒资源监控、自动及外部硬停止、生产服务健康检测、按域名关联和分阶段报告、Pi 负载矩阵均未完成。不得将此版本用于真实车辆实验。
