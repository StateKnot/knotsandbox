# Instance details and evidence

`GET /v1/instances?project_id=…&q=ingest&limit=50` filters by a literal, case-sensitive name substring or a full lowercase, hyphenated instance UUID within the authorized project. Omit `q` for the complete list. A supplied filter accepts 1–63 lowercase ASCII letters, digits or hyphens. An empty value, wildcard or other character is invalid. Filtering precedes the UUID page limit. Keep the project and query fixed when passing `next_after` as `after`, and start again without a cursor on any filter change. This is a live list. Reads recheck the project grant after the query, including after database waits.

`GET /v1/instances/{id}/details` requires the same live `instances:read` project grant as the existing instance endpoint. It returns one read-only repeatable-read database snapshot containing the instance record, workspace retention/deletion state and size, pinned template digest/runner version, security policy version, compute lease and lifecycle evidence. It does not mutate state or call Kubernetes while rendering the response.

The existing `GET /v1/instances/{id}` contract remains unchanged. Details return `X-Instance-ETag` for subsequent instance mutations and use `Cache-Control: no-store`; they do not issue a strong `ETag` for a response containing derived time values. `as_of` is the database time used to evaluate lease remaining time and evidence age. An expired lease or accepted stop is not proof that the VM has terminated.

Launch readiness reports its lifecycle-reconciler source, verification time and generation, and whether its stored generation/launch/Pod/epoch still match the instance and current cluster epoch. `VERIFIED_CURRENT_LAUNCH` means that launch has a matching validation record. It does not say the workload is still healthy, network isolation was independently certified, the user is currently allowed to execute, or a new dispatcher can skip a fresh authoritative check.

The worker currently writes observations while reconciling lifecycle operations; it has no continuous health sampler for a completed RUNNING instance. Accordingly, `runtime_health` is always `UNKNOWN` with reason `CONTINUOUS_OBSERVATION_UNAVAILABLE`. Historical records remain visible rather than silently becoming a fabricated current health status.

Observation freshness uses an explicit 60-second reporting threshold (`recent_threshold_seconds`): missing timestamps are `MISSING`, timestamps in the future are `INVALID_TIMESTAMP`, age over 60 seconds is `HISTORICAL`, and other timestamps are `RECENT`. This fixed API reporting threshold is documented and returned in the response; it is not a background monitoring interval or permission to execute. A recent lifecycle observation still does not establish current health.

Active execution metadata has a separate `executions:read` check. Without that grant the subview is `REDACTED` with a null resource, and the instance response still succeeds. With the grant it returns `AVAILABLE` metadata, `NONE` when there is no active execution, or `UNKNOWN` when an execution activity pointer has no matching held execution slot. No argv, environment, output reference, output content or guest result is included. Workspace volume identifiers, key references, namespace/storage configuration and raw policy JSON are also withheld.

# API process readiness

`GET /health/ready` checks database access and the platform configuration singleton. A reachable but uninitialized database returns `503 PLATFORM_NOT_INITIALIZED`. Safe mode keeps readiness at 204 so read and safety-stop requests can continue. This endpoint does not attest runtime health or isolation.

## 标签、筛选与维护状态

迁移 0058 和当前应用角色授权须一起安装。项目内查询可将精确的 `tag` 与名称片段或 UUID 参数 `q` 同时使用，服务端在分页前筛选。筛选条件改变时从首页重新读取。标签只用于搜索，不能参与调度、运行时授权或网络策略。

实例详情的 `tag_set` 含有排序后的 `tags` 和十进制字符串 `version`，空集合的初始版本为 `"1"`。替换全部标签使用 `PUT /v1/instances/{id}/tags`，提交 `{"tags":["batch","team-a"]}`，清空传空数组。请求需要项目内 `instances:read` 与 `instances:tag`、`Idempotency-Key` 及强条件头 `If-Match: "1"`。版本独立于实例规格。最多 16 项，每项匹配 `[a-z0-9][a-z0-9_-]{0,31}`，拒绝重复。版本冲突返回 412，重新读取后由用户决定是否覆盖。回执不明时沿用原请求和原键。请勿在标签中存放秘密或人员隐私。

`maintenance_impact` 区分平台安全模式和历史集群代次。页面在观测时效窗口外显示 UNKNOWN。任何历史快照都不能保证下一次操作获准。
