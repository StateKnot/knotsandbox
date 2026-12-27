# 交互终端传输协议

当前提供 Rust 传输模块、来宾 Runner、数据库会话账本、CONNECT 准入和会话监督器。公开能力 `terminal_sessions` 保持关闭。测试中的回环路径仅用于协议验收，暂未接入产品 HTTP 路由，也未在真实集群完成验收。

## 会话与回收

顺序应用迁移 0053 至 0055，并同步应用 `scripts/sql/` 下的 `roles.sql`、`admission-role.sql`、`worker-role.sql` 和 `termination-role.sql`。升级前应暂停派发并排空旧版本 Worker，确认新版本的租户策略、角色授权与回收测试通过后再启用内部调用。迁移不创建用户授权，现有项目通配授权仍然匹配新动作。

管理员可通过[项目授权 API](grants.md#interactive-terminal-access)或控制台的「账户与授权」为已登记的主体创建、停用、恢复或撤销 `sessions:create`。此操作不附带 `instances:hard_stop`。两种权限须分别审核，授权版本变化后旧票据或活动会话不能恢复使用。调用方仍需检查 `terminal_sessions` 能力。

1. 已认证的调用方通过 `Database::issue_terminal_ticket` 申请票据，须具备项目的 `sessions:create` 与 `instances:hard_stop`。请求时长为 1 至 3600 秒，且须完全落在身份、授权及计算租约有效期内。票据最长 30 秒可兑换。只在签发响应中返回一次随机凭证，库内只存摘要。签发不占用活动槽。
2. `redeem_terminal_ticket` 同时验证凭证、已认证身份、授权版本、实例版本和本次启动身份。工作区和实例加锁后，同一事务内消费凭证、占用排他槽、写事件和审计。提交后 `TerminalLease::take_attempt` 仅返回一次传输参数。响应丢失时不能重发派发请求。
3. 准入服务只允许指定网关的真实 CONNECT。它检查命令、TTY、节点、Pod、PVC 和网络策略，然后锁定工作区、实例与会话。在同一租户内重新核对运行代次、授权快照、会话期限及覆盖整个计算租约的节点认证。提交首个 AdmissionReview UID 后才允许连接。同一 UID 的重试仍需通过全部检查，其他 UID 一律拒绝。请求方不能用此机制重发 exec。
4. `Database::supervise_terminal` 接管升级返回的 `TerminalWatch`，立即开始心跳，此后按 5 秒节奏复核。每次心跳受上一次截止时间约束，不延长会话有效期。监督器丢失后，最近一次成功心跳或兑换后最多 15 秒进入可回收状态。
5. 已准入的同一次派发收到可信退出证据后，监督器在事务内记入退出码和 `terminal.exited`，仅归还本次活动槽。实例继续运行并保留计算租约，待同时进行的文件传输结束后才可开始空闲计时。非零退出码也表示进程已经结束。
6. 断线、撤权、超时或退出证据不完整时，`interrupt_terminal` 唤醒定时器并保留活动槽。定时器复核归属后提交整机停机，可能中断同一实例的其他后台服务。只有可信停机证明与卷清理回执同时成立才归还计算配额，保留工作区并将进程结果记为未知。实际回收耗时还取决于 Worker 调度、停机和卷清理。

## 网关调用约束

1. 会话服务须核验租户、项目、主体、授权版本、用途和到期时间，在数据库事务内消费一次性会话凭证，排他占用实例活动槽并持久化唯一派发尝试。终端凭证不能用于管理 API。凭证、输入和输出不得出现在 URL、审计详情或日志里。
2. 从持久记录构造 `TerminalAttempt`。从 `GatewayRuntime::verify` 取得本次新鲜的 `VerifiedRuntime`。传入关闭自动重试的 Kubernetes 客户端和由会话监督器持有的撤销令牌。客户端不得提供命名空间、Pod、容器、命令或终端参数之外的运行配置。
3. 调用 `TerminalAttempt::upgrade` 后立即调度 `Database::supervise_terminal(&lease, watch)`，并返回 HTTP 升级响应。不能在返回响应前等待会话结束。升级失败时主动调用 `interrupt_terminal`。传输层拒绝过期或超过一小时的尝试。
4. 只有 Kubernetes 状态通道返回可解析的退出状态且正常关闭，传输层才生成 `TerminalExit`。监督器用当前会话、派发与启动身份核对证据，在事件写入后再次核对授权、活动槽和截止时间。等待期间授权变化会回滚退出记录及活动槽释放。禁止从用户输入、来宾文本或断开连接推断退出码。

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

测试通过两个真实回环 WebSocket 和 Linux 伪终端验证收发。Kubernetes API 和 kubelet 由协议测试端代替。账本用 `scripts/test-local-acceptance.py` 中的 `terminal_ledger` 组独立验证。`grants` 组覆盖签名 API 和实际 Node SDK，`admission` 组通过独立数据库角色和回环连接覆盖并发准入、管理撤权、退出与断线。生产开放仍需完成终端连接 API、客户端和真实集群验证。
