import { useState } from "react";
import type { Context } from "./App.tsx";
import type { Schema } from "./api.ts";
import { idleStates } from "./idle-policy.ts";

// A completed attempt (including a precondition failure) changes the parent
// revision. Never carry a draft or confirmation over to the next snapshot.
function useSave(context: Context, path: string, version: string) {
  const [pending, setPending] = useState(false);
  return {
    pending,
    async save(
      change: Schema["ProjectIdleChange"] | Schema["IdlePolicyChange"],
    ) {
      if (pending) return;
      setPending(true);
      try {
        await context.perform(path, change, `"${version}"`, "PUT");
      } catch {
        // perform owns the shared error banner and reconciliation record.
      } finally {
        setPending(false);
      }
    },
  };
}
export function ProjectIdleForm({
  context,
  policy,
}: {
  context: Context;
  policy: Schema["ProjectIdleDefault"];
}) {
  const original = policy.mode === "DISABLED" ? null : policy.timeout_seconds;
  const [enabled, setEnabled] = useState(original !== null);
  const [duration, setDuration] = useState(original?.toString() ?? "");
  const { pending, save } = useSave(
    context,
    `/v1/projects/${policy.project_id}/idle-policy`,
    policy.version,
  );
  return (
    <form
      className="form-grid"
      onSubmit={(e) => {
        e.preventDefault();
        void save(
          enabled
            ? {
                mode: "STOP_AFTER_PLATFORM_IDLE",
                timeout_seconds: Number(duration),
              }
            : { mode: "DISABLED" },
        );
      }}
    >
      <div className="wide">
        <strong>
          当前默认值 · {original === null ? "已关闭" : `${original} 秒`}
        </strong>
        <span className="muted"> · 项目版本 {policy.version}</span>
        <p>
          只影响此后创建的任务实例。创建时记录时长，已有实例保持原值。每台实例仍须单独授权整机停机。
        </p>
      </div>
      <label className="idle-check wide">
        <input
          type="checkbox"
          checked={enabled}
          onChange={(e) => setEnabled(e.target.checked)}
        />
        为新实例记录闲置时长
      </label>
      {enabled && (
        <label className="field">
          <span>项目默认时长（秒）</span>
          <input
            type="number"
            required
            min={1}
            max={86399}
            value={duration}
            onChange={(e) => setDuration(e.target.value)}
          />
          <small>1 至 86399 秒，须短于项目最大租期。</small>
        </label>
      )}
      <div className="wide">
        <button
          className="primary"
          disabled={pending || (enabled ? Number(duration) : null) === original}
        >
          保存项目默认值
        </button>
      </div>
    </form>
  );
}

type Action = Schema["IdlePolicyChange"]["action"];
const modes = {
  ENABLED: "已配置启用",
  PAUSED: "已暂停",
  REVOKED: "已撤销",
  EXEMPT: "已豁免",
};
const actionHelp: Record<Action, string> = {
  ENABLE_DEFAULT: "使用创建时冻结的秒数。后续项目修改不会改变该值。",
  ENABLE: "覆盖当前实例的闲置时长，重新开始计时。",
  PROTECT:
    "只能延后闲置停机，保护截止时间不能超过当前委派期限。保护不会延长计算租期。",
  PAUSE: "保留时长，移除停机授权。恢复时须重新确认和授权。",
  EXEMPT: "清除时长与授权，标记为豁免。已有保护在本次运行内保留。",
  REVOKE: "清除时长并撤销授权。已有保护在本次运行内保留。",
};
const localTime = (value: string | null | undefined) =>
  value ? new Date(value).toLocaleString("zh-CN", { hour12: false }) : "—";
type InstanceProps = {
  context: Context;
  instance: Schema["Instance"];
  policy: Schema["IdlePolicySnapshot"];
};
export function InstanceIdleForm({ context, instance, policy }: InstanceProps) {
  const { creation_default: origin, configuration: c } = policy;
  const current =
    c?.generation === String(instance.runtime_generation) ? c : undefined;
  const persistent = origin?.workload_profile === "PERSISTENT_SERVICE";
  const [action, setAction] = useState<Action | "">("");
  const active =
    instance.desired_state === "RUNNING" &&
    instance.stop_accepted_at === null &&
    Date.parse(policy.compute_lease_expires_at) >
      Date.parse(policy.evaluated_at);
  const canEnable =
    active &&
    !persistent &&
    instance.observed_state === "RUNNING" &&
    instance.active_operation_id === null;
  const { save, pending } = useSave(
    context,
    `/v1/instances/${instance.id}/idle-policy`,
    String(instance.spec_version),
  );
  const frozen = !origin
    ? "未记录创建快照"
    : persistent
      ? "持续服务 · 禁止闲置停机"
      : `任务 · ${origin.timeout_seconds === null ? "已关闭" : origin.timeout_seconds + " 秒"} · 项目版本 ${origin.project_version}`;
  const delegation = c?.authorized
    ? "本次运行已授权"
    : !c
      ? "尚未授权"
      : !current
        ? "上次运行的授权已失效"
        : "本次运行无有效授权";
  return (
    <section className="idle-panel">
      <div className="section-heading">
        <h3>闲置停机</h3>
        <span className="muted">实例版本 {instance.spec_version}</span>
      </div>
      <div className="idle-facts">
        <div>
          <small>创建时冻结值</small>
          <strong>{frozen}</strong>
        </div>
        <div>
          <small>
            实例配置{c && ` · 第 ${c.generation} 代 · 版本 ${c.version}`}
          </small>
          <strong>{c ? modes[c.mode] : "未单独配置"}</strong>
          {c?.timeout_seconds && (
            <span>
              {c.project_default_version ? "创建时默认" : "实例覆盖"} ·{" "}
              {c.timeout_seconds} 秒
            </span>
          )}
        </div>
        <div>
          <small>整机停机授权 · 当前第 {instance.runtime_generation} 代</small>
          <strong>{delegation}</strong>
          {current?.delegation_expires_at && (
            <span>委派截止 {localTime(current.delegation_expires_at)}</span>
          )}
        </div>
      </div>
      <p className="muted fine">
        服务端评估于 {localTime(policy.evaluated_at)}
        （本地时间）。刷新详情可查看最新状态。
      </p>
      <dl className="idle-times">
        <div>
          <dt>实际计时</dt>
          <dd>
            {idleStates[policy.idle_status]}
            {policy.idle_timeout_seconds &&
              ` · ${policy.idle_timeout_seconds} 秒`}
          </dd>
        </div>
        <div>
          <dt>最后平台活动</dt>
          <dd>{localTime(policy.last_activity_at)}</dd>
        </div>
        <div>
          <dt>闲置起点</dt>
          <dd>{localTime(policy.idle_since)}</dd>
        </div>
        <div>
          <dt>闲置截止</dt>
          <dd>{localTime(policy.idle_deadline)}</dd>
        </div>
        <div>
          <dt>本次运行保护截止</dt>
          <dd>{localTime(current?.protected_until)}</dd>
        </div>
        <div>
          <dt>计算租期截止</dt>
          <dd>{localTime(policy.compute_lease_expires_at)}</dd>
        </div>
      </dl>
      {policy.due_stop_reason && (
        <p className="notice">
          {policy.due_stop_reason === "LEASE_EXPIRED"
            ? "计算租期已到期"
            : "已达到闲置期限"}
          ，实际停机进度请查看操作记录。
        </p>
      )}
      <p>
        平台只根据已确认的执行、会话和文件活动判断闲置。结果未知会阻止闲置停机，低
        CPU 或 GPU 利用率不会触发停机。计算租期到期优先，保护和豁免均不续租。
      </p>
      {persistent ? (
        <p className="notice">持续服务在整个实例生命周期内禁止启用闲置停机。</p>
      ) : (
        !canEnable && (
          <p className="notice">
            仅可为租期内、已确认运行且无进行中操作的任务实例启用。
          </p>
        )
      )}
      {instance.desired_state !== "DELETED" && (
        <div className="form-grid">
          <label className="field">
            <span>变更方式</span>
            <select
              value={action}
              disabled={pending}
              onChange={(e) => setAction(e.target.value as Action | "")}
            >
              <option value="">选择要执行的操作</option>
              {canEnable && origin?.timeout_seconds && (
                <option value="ENABLE_DEFAULT">启用创建时默认值</option>
              )}
              {canEnable && <option value="ENABLE">启用实例覆盖</option>}
              {active && current?.authorized && (
                <option value="PROTECT">延长闲置保护</option>
              )}
              {current?.mode === "ENABLED" && (
                <option value="PAUSE">暂停策略</option>
              )}
              <option value="EXEMPT">豁免实例</option>
              <option value="REVOKE">撤销策略</option>
            </select>
          </label>
          {action && (
            <ChangeForm
              key={action}
              action={action}
              policy={policy}
              protectedUntil={current?.protected_until ?? null}
              save={save}
              pending={pending}
            />
          )}
        </div>
      )}
    </section>
  );
}

function ChangeForm({
  action,
  policy,
  protectedUntil,
  save,
  pending,
}: {
  action: Action;
  policy: Schema["IdlePolicySnapshot"];
  protectedUntil: string | null;
  save: (body: Schema["IdlePolicyChange"]) => Promise<void>;
  pending: boolean;
}) {
  const [duration, setDuration] = useState("");
  const [period, setPeriod] = useState("");
  const [confirmed, setConfirmed] = useState(false);
  const enable = action === "ENABLE" || action === "ENABLE_DEFAULT";
  const timeout =
    action === "ENABLE_DEFAULT"
      ? (policy.creation_default?.timeout_seconds ?? 0)
      : Number(duration);
  // Anchor absolute deadlines to the displayed server evaluation. Waiting in
  // the form or replaying the saved body cannot extend a delegation.
  const start = Date.parse(policy.evaluated_at);
  const end = start + Number(period) * 1000;
  const protection = protectedUntil ? Date.parse(protectedUntil) : 0;
  const lease = Date.parse(policy.compute_lease_expires_at);
  const bounded =
    Number.isInteger(Number(period)) &&
    end > start &&
    end <= lease &&
    end <= start + 86400000;
  const until = bounded ? new Date(end).toISOString() : null;
  let issue = "";
  if (period) {
    if (!bounded) issue = "时长须为正整数，且不能超过剩余租期或 24 小时。";
    else if (enable && timeout > 0 && timeout >= Number(period))
      issue = `委派有效期必须长于 ${timeout} 秒。`;
    else if (enable && end < protection)
      issue = "委派截止时间必须覆盖本次运行已有的保护。";
    else if (action === "PROTECT") {
      if (end <= protection) issue = "新保护必须晚于已有的保护截止时间。";
      else if (end > Date.parse(policy.configuration!.delegation_expires_at!))
        issue = "保护截止时间不能晚于委派截止时间。";
    }
  }
  let change: Schema["IdlePolicyChange"] | null = null;
  if (action === "ENABLE" || action === "ENABLE_DEFAULT") {
    if (
      until &&
      !issue &&
      confirmed &&
      Number.isInteger(timeout) &&
      timeout > 0
    ) {
      const consent = {
        confirm_task_vm_stop: true as const,
        delegation_expires_at: until,
      };
      change =
        action === "ENABLE"
          ? { action, timeout_seconds: timeout, ...consent }
          : { action, ...consent };
    }
  } else if (action === "PROTECT") {
    if (until && !issue) change = { action, until };
  } else change = { action };
  return (
    <form
      className="wide idle-action"
      onSubmit={(e) => {
        e.preventDefault();
        if (change) void save(change);
      }}
    >
      <p>{actionHelp[action]}</p>
      {(enable || action === "PROTECT") && (
        <>
          <div className="form-grid">
            {action === "ENABLE" && (
              <label className="field">
                <span>实例覆盖时长（秒）</span>
                <input
                  type="number"
                  required
                  min={1}
                  max={86400}
                  value={duration}
                  onChange={(e) => {
                    setConfirmed(false);
                    setDuration(e.target.value);
                  }}
                />
              </label>
            )}
            <label className="field">
              <span>{enable ? "委派有效期（秒）" : "保护时长（秒）"}</span>
              <input
                type="number"
                required
                min={1}
                max={86400}
                value={period}
                onChange={(e) => {
                  setConfirmed(false);
                  setPeriod(e.target.value);
                }}
              />
            </label>
          </div>
          <p className="muted">
            从服务端评估时间起算，最长 24 小时，且不得超过剩余租期。
            {!issue && until && `预计截止 ${localTime(until)}`}
          </p>
          {issue && (
            <p role="alert" className="error">
              {issue}
            </p>
          )}
        </>
      )}
      {enable && (
        <>
          <p>
            委派有效期须长于完整闲置窗口，并覆盖已有保护。需要
            instances:stop、instances:hard_stop 和 automations:write
            权限覆盖整个委派期。
          </p>
          <label className="idle-check">
            <input
              type="checkbox"
              checked={confirmed}
              onChange={(e) => setConfirmed(e.target.checked)}
            />
            我确认授权此任务实例整机停机，来宾内的所有后台任务也将终止。
          </label>
        </>
      )}
      <button
        className={enable ? "danger" : "primary"}
        disabled={pending || !change}
      >
        提交实例策略
      </button>
    </form>
  );
}
