# 交互终端传输协议

当前提供 Rust 传输模块和来宾 Runner。公开能力 `terminal_sessions` 保持关闭。测试中的回环路径仅用于协议验收，暂未接入产品 HTTP 路由或生产 CONNECT 准入。

## 网关调用约束

1. 会话服务须核验租户、项目、主体、授权版本、用途和到期时间，在数据库事务内消费一次性会话凭证，排他占用实例活动槽并持久化唯一派发尝试。终端凭证不能用于管理 API。凭证、输入和输出不得出现在 URL、审计详情或日志里。
2. 从持久记录构造 `TerminalAttempt`。从 `GatewayRuntime::verify` 取得本次新鲜的 `VerifiedRuntime`。传入关闭自动重试的 Kubernetes 客户端和由会话监督器持有的撤销令牌。客户端不得提供命名空间、Pod、容器、命令或终端参数之外的运行配置。
3. 调用 `TerminalAttempt::upgrade`。返回 HTTP 升级响应并持有 `TerminalWatch`。监督器持续核对授权和运行身份，失效或失去租约立即取消。有效期取票据、授权、计算租约和策略截止时间的最小值，传输层拒绝过期或超过一小时的尝试。
4. 等待 `TerminalWatch::wait`。只有收到 Kubernetes 状态通道中可解析的进程退出状态和正常关闭，才返回退出证据。用加锁后读取的会话 ID、派发尝试 ID 和运行身份调用 `TerminalExit::exit_for`。任何不匹配均取不到退出码。释放活动槽仍需验证当前租约。进程退出不能证明整机已停止。
5. 断线、超时、写阻塞、撤销、协议错误或监督器丢失均按结果不明确处理。保持活动槽，不重发同一次尝试。通过可信终止与卷清理流程完成回收。该模块自身没有修改数据库或释放资源的权限。

## 消息

连接使用 `knotsandbox.terminal.v1` 子协议。每次客户端二进制消息是 1 至 32768 字节的原始输入。客户端用文本消息调整窗口，例如 `{"type":"resize","cols":113,"rows":42}`。文本最多 128 字节，行列均限 1 至 4096，不接受其他字段。大小控制从原始输入中分离，任何输入首字节都不能选中远端状态通道。

客户端只接收二进制终端输出。必须使用隔离的终端渲染器，禁用剪贴板、外部链接自动打开及其他宿主操作。禁止把来宾字节当成 HTML、可信退出回执或控制消息。关闭连接后不得推断退出码。

远端要求 Kubernetes `v5.channel.k8s.io` 和独立的 TTY，合并标准输出与标准错误。通道 0 承载输入，1 承载输出，3 承载退出状态，4 承载窗口尺寸。远端单帧和单条消息均限 64 KiB，状态合计最多 16 KiB。每次写最多等待 5 秒，传输模块不维护无界队列。两端都受绝对截止时间和撤销信号控制。

## 来宾环境

调用形态固定为 `/usr/local/bin/sandbox-runner terminal --session-id UUID --dispatch-attempt-id UUID`。两个标识必须为小写、带连字符、非空的规范 UUID。Runner 要求 UID 和 GID 均为 1000，三个标准描述符指向同一终端，`/workspace` 是实际目录。Runner 清空继承环境，仅设置 HOME、PATH、TERM 和 LANG，再以 `/bin/sh -i` 替换自身。不能把这两个标识当成用户凭证。

## 本机复验

常规测试使用 `cargo test --locked --test terminal_transport --test runner`。Linux 端到端测试需在临时、非特权、禁用外部网络的容器中运行，使用空的可写 `/workspace`，镜像内有 Python 3、`/bin/sh` 和 `stty`。把构建的 Runner 和 `scripts/test-terminal-pty.py` 只读挂载至下列路径，另将 Linux 版 `terminal_transport` 测试可执行文件挂载到 `/test-terminal`。

```sh
python3 -B /pty-test.py /usr/local/bin/sandbox-runner
/test-terminal --include-ignored --nocapture
```

测试通过两个真实回环 WebSocket 和 Linux 伪终端验证收发。Kubernetes API 和 kubelet 由协议测试端代替。生产开放还需会话授权与账本、准入、失联回收和真实集群验证。
