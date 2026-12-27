# 交互终端传输协议

微服务使用独立的 `sandboxd --role terminal` 进程申请票据和建立交互连接。浏览器可通过控制台后端（BFF）访问同一个网关。真实集群、来宾隔离和生产负载仍待验收。

## 控制台接入

1. 先按下文部署独立终端进程，并为其配置只对可信服务开放的 HTTPS 入口，支持 HTTP/1.1 WebSocket 升级。关闭代理重试、重定向、帧录制及敏感请求头和响应正文日志。限制 BFF 的出站范围，允许访问指定网关即可，无须给管理 API 授予 Kubernetes exec 权限或终端数据库角色。
2. 在 [浏览器登录配置](browser-bff.md) 的 `SANDBOX_BROWSER_CONFIG_FILE` 顶层加入以下可选字段。网关地址使用独立的规范 HTTPS 源，不带路径或尾部斜杠。将签发网关证书的 CA 以只读 PEM 文件挂载到每个 API 副本，确保证书覆盖指定域名。未配置时路由关闭。

```json
{
  "terminal_gateway": {
    "origin": "https://terminal.example.internal:8443",
    "ca_file": "/etc/sandbox/terminal-ca.pem"
  }
}
```

3. 更新控制台代理和静态资源，确保同源 `/auth/terminal` 传递 Upgrade、Origin 和登录 Cookie。登录后检查项目能力 `api_features.terminal_sessions`。只有启用了适配器的 Cookie 请求才会返回 true。此字段不保证网关健康或用户授权。微服务继续显式配置独立网关地址。
4. 在实例详情中选择“交互终端”。实例必须运行且执行槽空闲。核对实例名称、连接时长和停机风险后再连接。窗口可切换 80×24、100×30 或 120×36。输出经按需加载的终端解析器处理，仅显示当前屏幕的文本单元，不执行 HTML、链接或剪贴板指令。结束时优先在来宾 shell 执行 `exit`，再检查事件和实例状态。**刷新、切页、注销、到期和断线都可能触发整机安全停机。**

### 浏览器协议与排错

使用同源 WSS 和唯一子协议 `knotsandbox.console.v1`。地址不带查询串。浏览器只携带 HttpOnly 会话 Cookie，升级成功后 5 秒内发送单个不超过 1024 字节的 UTF-8 首帧。以下占位符须由当前会话、实例快照和本次操作的 UUID 填充。

```json
{
  "type": "start",
  "tenant_id": "<tenant UUID>",
  "principal_id": "<principal UUID>",
  "csrf_token": "<current session CSRF token>",
  "instance_id": "<instance UUID>",
  "confirm_stop_instance_id": "<same instance UUID>",
  "spec_version": 7,
  "idempotency_key": "<fresh request UUID>",
  "duration_seconds": 45
}
```

后端将版本转为强 If-Match，使用固定 HTTPS 目标和当前用户身份申请并兑换一次性票据。请求时长不得超过登录会话、访问令牌、授权或计算租期的剩余时间。收到 `{"type":"ready"}` 后才可发送二进制输入和下文规定的 resize 帧。此消息仅确认上游协议升级。服务端每秒复查会话，单次查询最多等待 2 秒，失败即断开。终端与事件流共用每副本 64、每租户 16、每主体 4 的连接上限。

关闭码 4400 表示输入格式错误，4403 表示会话或权限检查未通过，4408 表示到期，4409 表示状态或版本冲突，4429 表示容量不足，4503 表示连接异常。不得自动重试。先核对实例、活动槽与事件，必要时等待未兑换票据失效。回滚时先排空活跃终端，再撤下选配字段和控制台入口。保留网关、Worker 及账本直至未决派发完成清理。

## 微服务接入

如需访问来宾内已运行的 TCP 服务，请按[授权端口代理](port-proxy.md)配置独立审批。两类会话共用进程和并发限制，票据和协议不能互换。

1. DBA 预先创建独立的 `sandbox_terminal` 登录角色，禁止继承其他角色、建库、建角色、复制和绕过 RLS。通过迁移专用身份运行 `sandboxd --role migrate`，安装迁移 0057 和按角色授权的 SQL。后补登录角色时重新执行同一迁移入口。不能把管理 API 数据库口令交给网关。
2. 在独立进程部署 `sandboxd --role terminal`。为 `SANDBOX_DATABASE_URL` 配置该登录角色及 `sslmode=verify-full`，设置数据库 CA。配置 `SANDBOX_OIDC_ISSUER`、`SANDBOX_OIDC_JWKS_URL` 和 `SANDBOX_OIDC_AUDIENCE`。作用域模式与管理端一致。启用 `SANDBOX_OIDC_SCOPE_PROFILE=action-scopes` 时需包含基础作用域和下文两项动作。不要挂载浏览器会话、OSS、签名或迁移凭据。
3. 设置 `SANDBOX_LISTEN` 与 `SANDBOX_API_TLS_CERT_FILE`、`SANDBOX_API_TLS_KEY_FILE`、`SANDBOX_API_TLS_CA_FILE`、`SANDBOX_API_TLS_SERVER_NAME`。只在明确的本机开发模式允许回环明文。入口必须支持 HTTP/1.1 升级，禁用重试、重定向、请求头和正文采集，关闭连接缓冲。终端票据和授权头不得进入代理日志。限制允许访问该入口的服务。
4. 为 `SANDBOX_DEPLOYMENT_CERTIFICATION_ID` 配置已审查的目标集群证据引用。网关使用现有 CONNECT 准入所绑定的 Kubernetes 网关身份，配置与执行网关完全一致的 RuntimeClass、DNS、存储和安全策略。正式启用前验证节点、Pod、PVC、PV、网络策略读取、CONNECT 准入和可信停机回收。不能给管理 API 新增 exec 权限。集群内须按其他进程的部署方式注入 `SANDBOX_PROCESS_POD_UID`。默认每副本最多 4 个并发连接，`SANDBOX_GATEWAY_CONCURRENCY` 可设置为 1 至 32。
5. 通过 `/health/live`、`/health/ready` 检查进程与平台安全模式。就绪并不证明任意实例可连接。发布或回滚前停止接收新连接，等待已有会话正常结束。强制摘除可能导致整机停机。回滚需保留当前数据库账本和兼容 Worker，待活动结清后再按迁移策略处理。

### 请求顺序

Node.js 22 及以上的微服务可直接使用 [TypeScript SDK 的 openTerminal](../sdk/typescript/README.md#interactive-terminal)。传入独立网关的 HTTPS 地址、身份提供方、租户、实例、强 ETag、已持久化的请求键、会话时长和输出回调即可。SDK 会完成以下两次请求。不要提前另行申请票据。部署时须让 HTTPS 与 WSS 同时信任网关证书，保持两端时钟同步。

- 从管理 API 读取实例强 ETag。向受信任的独立网关发送 `POST /v1/instances/{id}/terminal-sessions`。携带 `Authorization: Bearer …`、`X-Tenant-ID`、`If-Match`、`Idempotency-Key` 和 JSON 正文 `{"duration_seconds":45}`。请求体上限 1024 字节。每实例同时最多 8 张未过期且未兑换的票据。
- 201 响应包含 `session_id`、`ticket`、`ticket_expires_at` 和 `expires_at`。同一租户、主体、实例和请求键只签发一次，重放不会拿到密钥。若响应不明，检查事件与实例状态，等原票据失效后由调用方明确决定是否重新申请。遇到 412 重新读取版本，遇到 429 等待未用票据失效或网关容量恢复。
- 使用支持自定义请求头的 WSS 客户端访问同一网关的 `/v1/instances/{id}/terminal-sessions/{session_id}/connect`。再次提供同一身份的有效 Bearer 凭据、相同租户及 `X-Terminal-Ticket`。只声明 `knotsandbox.terminal.v1`。不接受查询串、Origin、Cookie 或升级请求体。101 仅确认 WebSocket 升级，远端执行还要经过 CONNECT 准入。不得自动重连。连接关闭后用事件和实例状态核对结果。
- 目标身份不符时，在兑换前拒绝，不占槽。兑换提交后即使丢失升级响应也保留派发记录，按安全停机路径处理。详见[正式接口](../openapi/sandbox-api.yaml)和[SDK 调用说明](../sdk/typescript/README.md#terminal-tickets)。

## 会话与回收

顺序应用迁移 0053 至 0056，并同步应用 `scripts/sql/` 下的 `roles.sql`、`terminal-role.sql`、`admission-role.sql`、`worker-role.sql` 和 `termination-role.sql`。升级前应暂停派发并排空旧版本 Worker，确认新版本的租户策略、角色授权与回收测试通过后再启用内部调用。迁移不创建用户授权，现有项目通配授权仍然匹配新动作。

管理员可通过[项目授权 API](grants.md#interactive-terminal-access)或控制台的「账户与授权」为已登记的主体创建、停用、恢复或撤销 `sessions:create`。此操作不附带 `instances:hard_stop`。两种权限须分别审核，授权版本变化后旧票据或活动会话不能恢复使用。微服务须由部署方提供受信任的终端网关地址。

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

SDK 每次只允许一次写入或窗口调整，调用方须等待完成后再写。输出回调按顺序处理，处理期间暂停读取，等待中的消息最多 64 条，含正在交付的字节总计最多 128 KiB。写入或输出回调超出 5 秒将断开。调用 `close()` 或取消信号也可能触发整机停机。`closed` 返回传输结果，业务方须从实例和事件接口核实进程退出与资源回收结果。

远端要求 Kubernetes `v5.channel.k8s.io` 和独立的 TTY，合并标准输出与标准错误。通道 0 承载输入，1 承载输出，3 承载退出状态，4 承载窗口尺寸。远端单帧和单条消息均限 64 KiB，状态合计最多 16 KiB。每次写最多等待 5 秒，传输模块不维护无界队列。两端都受绝对截止时间和撤销信号控制。

## 来宾环境

调用形态固定为 `/usr/local/bin/sandbox-runner terminal --session-id UUID --dispatch-attempt-id UUID`。两个标识必须为小写、带连字符、非空的规范 UUID。Runner 要求 UID 和 GID 均为 1000，三个标准描述符指向同一终端，`/workspace` 是实际目录。Runner 清空继承环境，仅设置 HOME、PATH、TERM 和 LANG，再以 `/bin/sh -i` 替换自身。不能把这两个标识当成用户凭证。

## 本机复验

常规测试使用 `cargo test --locked --test terminal_transport --test runner`。Linux 端到端测试需在临时、非特权、禁用外部网络的容器中运行，使用空的可写 `/workspace`，镜像内有 Python 3、`/bin/sh` 和 `stty`。把构建的 Runner 和 `scripts/test-terminal-pty.py` 只读挂载至下列路径，另将 Linux 版 `terminal_transport` 测试可执行文件挂载到 `/test-terminal`。

```sh
python3 -B /pty-test.py /usr/local/bin/sandbox-runner
/test-terminal --include-ignored --nocapture
```

测试通过两个真实回环 WebSocket 和 Linux 伪终端验证收发。Kubernetes API 和 kubelet 由协议测试端代替。账本用 `scripts/test-local-acceptance.py` 中的 `terminal_ledger` 组独立验证。`grants` 组覆盖签名 API 和实际 Node SDK，`admission` 组通过独立数据库角色和回环连接覆盖并发准入、管理撤权、退出与断线。同组的四个 HTTP 专项从正式终端进程出发，覆盖 Pod 身份不符、正常退出再申请、网关关停和票据重放。其中一项运行构建后的 Node SDK，使用临时 CA 验证 HTTPS、WSS、窗口尺寸、二进制收发和可信退出后再次申请。生产开放前仍需真实集群验证。
