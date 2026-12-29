# 受审批的来宾 TCP 端口

微服务通过[独立网关](terminal-transport.md#微服务接入)连接同一来宾中**已经监听**的 IPv4 TCP 服务。网关每次只启动一个固定的 Runner 子命令。目标恒为 `127.0.0.1`，只接受 1024–65535 的单个端口。无公网负载均衡、DNS、URL、路径转发或 Kubernetes `pods/portforward` 权限。运行中的命令、文件传输和交互会话共用实例的独占活动槽，不能靠另一个占槽命令维持监听。请用已批准镜像内的常驻服务。

**断线、过期或撤权可能导致整台实例停机。** 只为能承受停机且已保存数据的实例开通。审批约束网络目的地，不识别监听进程身份。非可信代码可能重新占用同一端口。客户端应验证应用层身份，例如使用双向 TLS，避免向未认证服务交付凭据。不要批准转发器、调试管理口或具备特权的本地服务。

## 安装和授权

1. 按终端部署说明执行迁移至 0057，并刷新角色权限。先更新 CONNECT 准入和来宾镜像，再部署网关和开放入口。需要支持 v5 关闭输入流的集群，限制代理只转发指定路由，关闭自动重试、重定向、请求头、响应正文和帧录制。禁止采集 `X-Port-Ticket`、`X-Terminal-Ticket` 和 Authorization。保留 Worker、安全停机、终止证明及存储保护流程。
2. 默认没有审批。可信产品管理员在受审计的数据库维护会话中按单次启动审批。运行服务不得持有表所有者权限。用 psql 绑定以下变量，核对审批单、项目、调用方、代次、启动 UUID、Pod UID、集群纪元和计算租期。只在恰好返回一行时提交并记录审批 UUID。示例有效期最多 10 分钟，期间可以申请多张独立票据。不可续期或改目的端口。

```sql
BEGIN;
SELECT set_config('app.tenant_id', :'tenant', true);
INSERT INTO instance_port_approvals
    (tenant_id, project_id, instance_id, principal_id, runtime_generation,
     launch_id, pod_uid, cluster_epoch, port, expires_at)
SELECT tenant_id, project_id, id, :'principal'::uuid, runtime_generation,
       launch_id, pod_uid, cluster_epoch, :'port'::integer,
       least(compute_lease_expires_at, clock_timestamp() + interval '10 minutes')
FROM instances
WHERE tenant_id = :'tenant'::uuid AND project_id = :'project'::uuid
  AND id = :'instance'::uuid AND runtime_generation = :'generation'::bigint
  AND launch_id = :'launch'::uuid AND pod_uid = :'pod'::uuid
  AND cluster_epoch = :'epoch'::uuid AND compute_lease_expires_at > clock_timestamp()
RETURNING id, port, approved_by, expires_at;
-- 核对一行后 COMMIT，其他情况 ROLLBACK。
```

3. 撤销同样需要受控维护会话。原记录永久保留，重新开放须重新审批。

```sql
BEGIN;
SELECT set_config('app.tenant_id', :'tenant', true);
UPDATE instance_port_approvals SET revoked_at = clock_timestamp()
WHERE tenant_id = :'tenant'::uuid AND project_id = :'project'::uuid
  AND instance_id = :'instance'::uuid AND id = :'approval'::uuid
  AND principal_id = :'principal'::uuid AND revoked_at IS NULL
RETURNING id, revoked_at;
-- 核对一行后 COMMIT，其他情况 ROLLBACK。
```

## 调用顺序

两次请求都使用独立网关的 HTTPS 源、`X-Tenant-ID` 和同一身份的有效 Bearer 令牌。需要项目内 `sessions:create` 和 `instances:hard_stop` 两项授权。禁用 Cookie、Origin 和查询串。字段见 [OpenAPI](../openapi/sandbox-api.yaml)。

1. 读取实例版本，保存新的幂等键，发送 `POST /v1/instances/{id}/port-sessions`。带 `If-Match`（双引号包围的版本号）、`Idempotency-Key` 和 `Content-Type: application/json`，正文例如 `{"approval_id":"<审批 UUID>","port":8080,"duration_seconds":45}`。时长 1–3600 秒，须同时落在审批、计算租期、令牌及产品授权期限内。201 响应含 `session_id`、`ticket`、`ticket_expires_at` 和 `expires_at`。密钥仅披露一次，最多 30 秒内兑换。不要在请求结果不明时自动换键重发。
2. 发送 HTTP/1.1 WSS 升级请求 `GET /v1/instances/{id}/port-sessions/{session_id}/connect`，另带 `X-Port-Ticket: <ksp1.票据>`，只协商 `knotsandbox.port.v1`。101 只表示升级成功。不要复用票据或自动重连。
3. 每个二进制消息携带 1–32768 字节。TCP 无消息边界，按应用协议组包。可发送一次精确文本 `{"type":"end"}` 关闭写入并继续读响应。其余文本和结束后写入均中断连接。写阻塞上限 5 秒。应用应主动结束会话，等待对端关闭。网关只在 Kubernetes 返回可信进程退出状态后正常归还槽。
4. 审批、身份和活动每 5 秒复核，监督租期最长 15 秒。独立的运行环境复核间隔 2 秒，单次最多 5 秒，检查 Pod、节点 UID 和存储等绑定。撤销对已建立连接有检测延迟。网关断线后，来宾进程的退出还需确认。未确认时保留活动槽并触发安全停机。检查实例状态和 `port.ticket_issued`、`port.redeemed`、`port.exited` 或 `port.interrupted` 事件。回滚先关闭新申请，排空连接，保留现有账本和回收服务。

## 验收范围

Node 服务可用 [openPortSession](../sdk/typescript/README.md#approved-port-session)。等待每次写入完成，调用一次 `end()` 后继续读取。按应用协议判断响应完整性，断开时核对事件与实例状态。

本地使用签名 HTTPS/WSS、PostgreSQL 和 Kubernetes 协议测试端验证准入及回收。Linux Runner 单独在离线非特权容器中运行 `python3 scripts/test-port-runner.py /usr/local/bin/sandbox-runner`，要求 UID/GID 1000、空工作区及可用的本机回环。上线前仍需在目标 Kata 集群检查真实 v5 半关闭、镜像常驻服务、节点替换、停机证明和并发容量。浏览器终端仅使用 PTY 协议。

## 审计与排错

用同一项目与实例筛选[项目审计与事件](history.md#historical-runtime-approvals)。签发、兑换、退出和中断记录可按会话 ID 和请求 ID 关联，事件流支持相同实例范围的补读。签发和兑换记录中的 `runtime_approval` 保存当时的版本依据。撤销模板或策略也会使活动会话在授权复核时中断。若触发整机停机，最终回收证明沿用共享交互账本的 `terminal.vm_terminated` 事件，须核对会话 ID 和停机操作 ID。
