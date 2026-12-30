import { test, expect } from "@playwright/test";
import type { Page, Route } from "@playwright/test";
import {
  tenant,
  project,
  instance,
  session,
  resource,
  caps,
  detail,
} from "./browser-fixtures.ts";

const projectPath = `/v1/projects/${project}/idle-policy`;
const instancePath = `/v1/instances/${instance}/idle-policy`;
const now = Date.now();
const time = (seconds: number) => new Date(now + seconds * 1000).toISOString();
const task = {
  ...resource,
  observed_state: "RUNNING",
  compute_lease_expires_at: time(3600),
};

async function enter(
  page: Page,
  respond: (route: Route, path: string) => Promise<void>,
  empty = false,
  active = task,
  ttlMax = 86400,
) {
  await page.route("**/auth/session", (route) =>
    route.fulfill({ json: session }),
  );
  await page.route("**/v1/**", async (route) => {
    const request = route.request();
    const path = new URL(request.url()).pathname;
    const h = request.headers();
    expect(h["x-tenant-id"]).toBe(tenant);
    expect(h.authorization).toBeUndefined();
    if (request.method() !== "GET") {
      expect(h["x-csrf-token"]).toBe(session.csrf_token);
      expect(h["idempotency-key"]).toMatch(/^[a-f0-9-]{36}$/);
      if (path.endsWith("/idle-policy")) expect(request.method()).toBe("PUT");
    }
    if (path === "/v1/capabilities")
      return route.fulfill({
        json: {
          ...caps,
          limits: {
            workspace_gib: { minimum: 20, maximum: 1024 },
            ttl_seconds: {
              minimum: 60,
              maximum: ttlMax,
              configured_default: 3600,
              explicit_value_required: ttlMax < 3600,
            },
          },
        },
      });
    if (path === "/v1/instances" && request.method() === "GET")
      return route.fulfill({
        json: { items: empty ? [] : [task], next_after: null },
      });
    if (path === `/v1/instances/${instance}/details`)
      return route.fulfill({ json: { ...detail, instance: active } });
    await respond(route, path);
  });
  await page.goto("/");
  await page.getByLabel("项目 ID", { exact: true }).fill(project);
  await page.getByRole("button", { name: "进入项目", exact: true }).click();
}

test("an empty project can change the future default without delegating a stop", async ({
  page,
}) => {
  let version = 9007199254740993n;
  const changes: unknown[] = [];
  await enter(
    page,
    async (route, path) => {
      expect(path).toBe(projectPath);
      if (route.request().method() === "PUT") {
        expect(route.request().headers()["if-match"]).toBe(`"${version}"`);
        changes.push(route.request().postDataJSON());
        version++;
      }
      await route.fulfill({
        headers: { etag: `"${version}"` },
        json: {
          project_id: project,
          version: String(version),
          ...(changes.at(-1) ?? { mode: "DISABLED" }),
        },
      });
    },
    true,
  );
  await page.getByRole("button", { name: "项目闲置策略" }).click();
  await expect(page.getByText("当前默认值 · 已关闭")).toBeVisible();
  await page.getByLabel("为新实例记录闲置时长").check();
  await page.getByLabel("项目默认时长（秒）").fill("300");
  expect(changes).toHaveLength(0);
  await page.getByRole("button", { name: "保存项目默认值" }).click();
  await expect(page.getByText("当前默认值 · 300 秒")).toBeVisible();
  await page.getByLabel("为新实例记录闲置时长").uncheck();
  await page.getByRole("button", { name: "保存项目默认值" }).click();
  await expect(page.getByText("当前默认值 · 已关闭")).toBeVisible();
  expect(changes).toEqual([
    { mode: "STOP_AFTER_PLATFORM_IDLE", timeout_seconds: 300 },
    { mode: "DISABLED" },
  ]);
});

const origin = {
  project_version: "2",
  workload_profile: "TASK",
  timeout_seconds: 60,
};
const snapshot = {
  instance_id: instance,
  creation_default: origin,
  evaluated_at: time(0),
  compute_lease_expires_at: time(3600),
  idle_status: "DISABLED",
  idle_timeout_seconds: null,
  idle_deadline: null,
  last_activity_at: null,
  idle_since: null,
  due_stop_reason: null,
};
async function panel(page: Page) {
  await page.getByRole("button", { name: resource.name, exact: true }).click();
  await page.getByRole("tab", { name: "闲置策略", exact: true }).click();
  return page.getByRole("tabpanel");
}

test("activation uses the frozen default, then protection, pause, override, exemption and revocation use the latest instance version", async ({
  page,
}) => {
  const active = { ...task };
  const changes: Record<string, any>[] = [];
  let config: Record<string, any> | undefined;
  await enter(
    page,
    async (route, path) => {
      expect(path).toBe(instancePath);
      const request = route.request();
      if (request.method() === "GET") {
        return route.fulfill({
          headers: {
            "x-instance-etag": `"${active.spec_version}"`,
            etag: '"999"',
          },
          json: {
            ...snapshot,
            configuration: config,
            ...(config?.authorized
              ? {
                  idle_status: "ACTIVITY_HELD",
                  idle_timeout_seconds: String(config.timeout_seconds),
                }
              : {}),
          },
        });
      }
      expect(request.headers()["if-match"]).toBe(`"${active.spec_version}"`);
      const change = request.postDataJSON();
      changes.push(change);
      active.spec_version++;
      const common = {
        generation: "1",
        version: String(active.spec_version),
        protected_until: config?.protected_until ?? null,
      };
      if (change.action.startsWith("ENABLE")) {
        config = {
          ...common,
          mode: "ENABLED",
          authorized: true,
          enabled_at: time(0),
          timeout_seconds: change.timeout_seconds ?? 60,
          delegation_expires_at: change.delegation_expires_at,
          ...(change.action === "ENABLE_DEFAULT"
            ? { project_default_version: "2" }
            : {}),
        };
      } else if (change.action === "PROTECT") {
        config = { ...config, ...common, protected_until: change.until };
      } else {
        config = {
          ...common,
          mode: (
            { PAUSE: "PAUSED", EXEMPT: "EXEMPT", REVOKE: "REVOKED" } as Record<
              string,
              string
            >
          )[change.action],
          authorized: false,
          enabled_at: null,
          delegation_expires_at: null,
          timeout_seconds:
            change.action === "PAUSE" ? config?.timeout_seconds : null,
          ...(change.action === "PAUSE"
            ? { project_default_version: "2" }
            : {}),
        };
      }
      await route.fulfill({
        headers: { "x-instance-etag": `"${active.spec_version}"` },
        json: {
          instance_id: instance,
          configuration: config,
          idempotency_expires_at: time(604800),
        },
      });
    },
    false,
    active,
  );
  const ui = await panel(page);
  await expect(ui.getByText("任务 · 60 秒 · 项目版本 2")).toBeVisible();
  await expect(ui.getByText("尚未授权")).toBeVisible();
  const action = ui.getByLabel("变更方式");
  const confirm = ui.getByRole("checkbox", { name: /整机停机/ });
  const send = ui.getByRole("button", { name: "提交实例策略" });
  await action.selectOption("ENABLE_DEFAULT");
  await ui.getByLabel("委派有效期（秒）").fill("900");
  await expect(send).toBeDisabled();
  await confirm.check();
  await ui.getByLabel("委派有效期（秒）").fill("60");
  await expect(send).toBeDisabled();
  await expect(ui.getByText("委派有效期必须长于 60 秒。")).toBeVisible();
  await expect(confirm).not.toBeChecked();
  await ui.getByLabel("委派有效期（秒）").fill("900");
  await confirm.check();
  expect(changes).toEqual([]);
  await send.click();
  await expect(ui.getByText("本次运行已授权")).toBeVisible();
  await expect(ui.getByText("创建时默认 · 60 秒")).toBeVisible();
  expect(changes[0]).toEqual({
    action: "ENABLE_DEFAULT",
    delegation_expires_at: time(900),
    confirm_task_vm_stop: true,
  });
  await action.selectOption("PROTECT");
  await ui.getByLabel("保护时长（秒）").fill("901");
  await expect(send).toBeDisabled();
  await expect(
    ui.getByText("保护截止时间不能晚于委派截止时间。"),
  ).toBeVisible();
  await ui.getByLabel("保护时长（秒）").fill("180");
  await send.click();
  await expect(ui.getByText("实例版本 9")).toBeVisible();
  expect(changes[1]).toEqual({ action: "PROTECT", until: time(180) });
  await action.selectOption("PAUSE");
  await send.click();
  await expect(ui.getByText("已暂停")).toBeVisible();
  await action.selectOption("ENABLE");
  await ui.getByLabel("实例覆盖时长（秒）").fill("30");
  await ui.getByLabel("委派有效期（秒）").fill("90");
  await confirm.check();
  await expect(send).toBeDisabled();
  await ui.getByLabel("委派有效期（秒）").fill("1200");
  await confirm.check();
  await send.click();
  await expect(ui.getByText("实例覆盖 · 30 秒")).toBeVisible();
  await action.selectOption("EXEMPT");
  await send.click();
  await expect(ui.getByText("已豁免")).toBeVisible();
  await action.selectOption("REVOKE");
  await send.click();
  await expect(ui.getByText("已撤销")).toBeVisible();
  expect(changes.slice(2)).toEqual([
    { action: "PAUSE" },
    {
      action: "ENABLE",
      timeout_seconds: 30,
      delegation_expires_at: time(1200),
      confirm_task_vm_stop: true,
    },
    { action: "EXEMPT" },
    { action: "REVOKE" },
  ]);
});

test("a 412 refreshes the snapshot, clears consent and never resends across versions", async ({
  page,
}) => {
  const active = { ...task };
  let writes = 0;
  await enter(
    page,
    async (route, path) => {
      expect(path).toBe(instancePath);
      if (route.request().method() === "GET")
        return route.fulfill({
          headers: { "x-instance-etag": `"${active.spec_version}"` },
          json: snapshot,
        });
      expect(route.request().headers()["if-match"]).toBe('"7"');
      writes++;
      active.spec_version = 8;
      return route.fulfill({ status: 412, json: { code: "VERSION_MISMATCH" } });
    },
    false,
    active,
  );
  const ui = await panel(page);
  await ui.getByLabel("变更方式").selectOption("ENABLE_DEFAULT");
  await ui.getByLabel("委派有效期（秒）").fill("600");
  await ui.getByRole("checkbox", { name: /整机停机/ }).check();
  await ui.getByRole("button", { name: "提交实例策略" }).click();
  await expect(page.getByRole("alert")).toHaveText(/VERSION_MISMATCH/);
  await expect(ui.getByText("实例版本 8")).toBeVisible();
  await expect(ui.getByLabel("变更方式")).toHaveValue("");
  await ui.getByLabel("变更方式").selectOption("ENABLE_DEFAULT");
  await expect(
    ui.getByRole("checkbox", { name: /整机停机/ }),
  ).not.toBeChecked();
  await page.getByRole("button", { name: "请求记录", exact: true }).click();
  await expect(page.getByText("REJECTED", { exact: true })).toBeVisible();
  await expect(
    page.getByRole("button", { name: "显式重试原请求" }),
  ).toHaveCount(0);
  expect(writes).toBe(1);
});
test("a persistent service never offers activation, and expiry takes precedence", async ({
  page,
}) => {
  const active = { ...task, compute_lease_expires_at: time(-1) };
  await enter(
    page,
    async (route, path) => {
      expect(path).toBe(instancePath);
      expect(route.request().method()).toBe("GET");
      return route.fulfill({
        headers: { "x-instance-etag": '"7"' },
        json: {
          ...snapshot,
          compute_lease_expires_at: time(-1),
          due_stop_reason: "LEASE_EXPIRED",
          creation_default: {
            ...origin,
            workload_profile: "PERSISTENT_SERVICE",
            timeout_seconds: null,
          },
        },
      });
    },
    false,
    active,
  );
  const ui = await panel(page);
  await expect(ui.getByText("持续服务 · 禁止闲置停机")).toBeVisible();
  await expect(ui.getByText(/计算租期已到期/)).toBeVisible();
  await expect(ui.locator("option[value^=ENABLE]")).toHaveCount(0);
});
test("a running persistent service is ineligible even with a live lease", async ({
  page,
}) => {
  await enter(page, async (route) =>
    route.fulfill({
      headers: { "x-instance-etag": '"7"' },
      json: {
        ...snapshot,
        creation_default: {
          ...origin,
          workload_profile: "PERSISTENT_SERVICE",
          timeout_seconds: null,
        },
      },
    }),
  );
  const ui = await panel(page);
  await expect(ui.getByText("持续服务 · 禁止闲置停机")).toBeVisible();
  await expect(ui.locator("option[value^=ENABLE]")).toHaveCount(0);
});
test("create opts into persistent service only by explicit choice", async ({
  page,
}) => {
  const creations: Record<string, unknown>[] = [];
  await enter(
    page,
    async (route, path) => {
      expect(path).toBe("/v1/instances");
      expect(route.request().method()).toBe("POST");
      creations.push(route.request().postDataJSON());
      await route.fulfill({ status: 202, json: { resource } });
    },
    true,
  );
  for (const service of [false, true]) {
    await page.getByRole("button", { name: /创建实例/ }).click();
    await page.getByLabel("实例名称").fill(service ? "long-service" : "job");
    await page.getByLabel("已批准模板版本 ID").fill(project);
    await page.getByLabel("已批准安全策略版本 ID").fill(instance);
    const checkbox = page.getByRole("checkbox", { name: /持续服务/ });
    await expect(checkbox).not.toBeChecked();
    if (service) await checkbox.check();
    await page.getByRole("button", { name: "提交创建请求" }).click();
    await expect(checkbox).toHaveCount(0);
  }
  expect(creations).toHaveLength(2);
  expect(creations[0]).not.toHaveProperty("workload_profile");
  expect(creations[1]).toHaveProperty("workload_profile", "PERSISTENT_SERVICE");
});
test("stale generation and missing mutation version fail closed", async ({
  page,
}) => {
  let reads = 0;
  await enter(
    page,
    async (route, path) => {
      expect(path).toBe(instancePath);
      expect(route.request().method()).toBe("GET");
      reads++;
      return route.fulfill({
        headers: reads === 1 ? { "x-instance-etag": '"7"' } : { etag: '"7"' },
        json: {
          ...snapshot,
          configuration: {
            generation: "1",
            version: "5",
            mode: "ENABLED",
            enabled_at: time(-1),
            delegation_expires_at: time(90),
            authorized: false,
            timeout_seconds: 60,
            protected_until: time(30),
          },
        },
      });
    },
    false,
    { ...task, runtime_generation: 2 },
  );
  const ui = await panel(page);
  await expect(ui.getByText("上次运行的授权已失效")).toBeVisible();
  await expect(
    ui.locator("option[value=PROTECT],option[value=PAUSE]"),
  ).toHaveCount(0);
  await page.getByRole("button", { name: "刷新详情" }).click();
  await expect(ui.getByRole("alert")).toHaveText(/IDLE_SNAPSHOT_MISMATCH/);
  await expect(ui.getByLabel("变更方式")).toHaveCount(0);
});

test("an older task with no creation snapshot permits only manual activation and fits a narrow viewport", async ({
  page,
}, info) => {
  const { creation_default, ...legacy } = snapshot;
  await enter(page, async (route) =>
    route.fulfill({ headers: { "x-instance-etag": '"7"' }, json: legacy }),
  );
  const ui = await panel(page);
  await expect(ui.getByText("未记录创建快照")).toBeVisible();
  await expect(ui.locator("option[value=ENABLE_DEFAULT]")).toHaveCount(0);
  await ui.getByLabel("变更方式").selectOption("ENABLE");
  await ui.getByLabel("实例覆盖时长（秒）").fill("60");
  await ui.getByLabel("委派有效期（秒）").fill("600");
  for (const width of [1280, 390]) {
    await page.setViewportSize({ width, height: 900 });
    expect(
      await ui.evaluate(
        (element) =>
          element.scrollWidth <= element.clientWidth &&
          element.getBoundingClientRect().right <= window.innerWidth,
      ),
    ).toBe(true);
    await ui.screenshot({ path: info.outputPath(`idle-${width}.png`) });
  }
});

test("mismatched project and inconsistent effective delegation never expose write controls", async ({
  page,
}) => {
  await enter(page, async (route, path) => {
    expect(route.request().method()).toBe("GET");
    if (path === projectPath)
      return route.fulfill({
        headers: { etag: '"1"' },
        json: { project_id: instance, version: "1", mode: "DISABLED" },
      });
    return route.fulfill({
      headers: { "x-instance-etag": '"7"' },
      json: {
        ...snapshot,
        configuration: {
          generation: "1",
          version: "7",
          mode: "ENABLED",
          enabled_at: time(-1),
          delegation_expires_at: time(90),
          authorized: true,
          timeout_seconds: 60,
          protected_until: null,
          project_default_version: "4",
        },
      },
    });
  });
  await page.getByRole("button", { name: "项目闲置策略" }).click();
  await expect(page.getByText("INVALID_PROJECT_IDLE_POLICY")).toBeVisible();
  await expect(
    page.getByRole("button", { name: "保存项目默认值" }),
  ).toHaveCount(0);
  const ui = await panel(page);
  await expect(ui.getByRole("alert")).toHaveText(
    "INVALID_INSTANCE_IDLE_POLICY",
  );
  await expect(ui.getByLabel("变更方式")).toHaveCount(0);
});

const workspacePath = `/v1/workspaces/${resource.workspace_id}`;
const workspace = {
  ...detail.workspace,
  status: "AVAILABLE",
  tenant_id: tenant,
  project_id: project,
  spec_version: 11,
  active_operation_id: null,
  created_at: time(0),
  automatic_delete_expires_at: null,
};
async function openWorkspace(page: Page) {
  await page.getByRole("button", { name: resource.name, exact: true }).click();
  await page
    .getByRole("tab", { name: "工作区", exact: true })
    .click({ timeout: 4000 });
  return page.getByRole("tabpanel");
}

test("retention is independent of backups, expires separately and requires the exact workspace to delegate deletion", async ({
  page,
}) => {
  const saved: Record<string, unknown>[] = [];
  let state: Record<string, unknown> = { ...workspace };
  await enter(page, async (route, path) => {
    expect(path).toBe(workspacePath);
    const request = route.request();
    if (request.method() !== "GET") {
      expect(request.method()).toBe("PATCH");
      expect(request.headers()["if-match"]).toBe(`"${state.spec_version}"`);
      const change = request.postDataJSON();
      saved.push(change);
      state = {
        ...state,
        spec_version: 11 + saved.length,
        retention_until: change.retention_until ?? state.retention_until,
        automatic_delete_expires_at: change.authorization_expires_at ?? null,
      };
    }
    await route.fulfill({
      headers: { etag: `"${state.spec_version}"` },
      json: state,
    });
  });
  const view = await openWorkspace(page);
  const deadline = await page.evaluate(() =>
    new Date("2036-01-12T12:00").toISOString(),
  );
  await view.getByLabel("保留至（本地时间）").fill("2036-01-12T12:00");
  await view.getByRole("button", { name: "延长保留期" }).click();
  const authorize = view.getByRole("button", { name: "预授权到期删除" });
  await expect(authorize).toBeDisabled();
  await expect(
    view.getByRole("button", { name: "永久删除工作区" }),
  ).toBeDisabled();
  const window = view.getByLabel("到期后授权时长（分钟）");
  await window.fill("1441");
  await expect(authorize).toBeDisabled();
  await window.fill("60");
  await authorize.click();
  const dialog = page.getByRole("dialog");
  await dialog.getByRole("textbox").fill(instance);
  const submit = dialog.getByRole("button", { name: "确认提交" });
  await expect(submit).toBeDisabled();
  expect(saved).toEqual([{ action: "EXTEND", retention_until: deadline }]);
  await dialog.getByRole("textbox").fill(resource.workspace_id);
  await submit.click();
  await view.getByRole("button", { name: "撤销删除预授权" }).click();
  await expect(view.getByText("未记录预授权", { exact: true })).toBeVisible();
  expect(saved).toEqual([
    { action: "EXTEND", retention_until: deadline },
    {
      action: "AUTHORIZE_DELETE",
      confirm_workspace_id: resource.workspace_id,
      authorization_expires_at: new Date(
        Date.parse(deadline) + 3600000,
      ).toISOString(),
    },
    { action: "REVOKE_DELETE" },
  ]);
});

test("workspace conflicts clear the draft, and another project's response never enables a write", async ({
  page,
}) => {
  let writes = 0;
  await enter(page, async (route, path) => {
    expect(path).toBe(workspacePath);
    if (route.request().method() === "PATCH") {
      writes++;
      return route.fulfill({ status: 412, json: { code: "VERSION_MISMATCH" } });
    }
    return route.fulfill({
      headers: { etag: '"11"' },
      json: writes ? { ...workspace, project_id: instance } : workspace,
    });
  });
  const view = await openWorkspace(page);
  await view.getByLabel("保留至（本地时间）").fill("2036-01-12T12:00");
  await view.getByRole("button", { name: "延长保留期" }).click();
  await expect(view.getByRole("alert")).toHaveText(
    "WORKSPACE_SNAPSHOT_MISMATCH",
  );
  await expect(view.getByRole("button")).toHaveCount(0);
  expect(writes).toBe(1);
});

test("creation uses the selected approved versions, paging and the project's lease ceiling", async ({
  page,
}) => {
  const submitted: unknown[] = [];
  const template = {
    name: "python",
    version: "9007199254740993",
    template_version_id: instance,
    workload_profile: "PERSISTENT_SERVICE",
    image_digest: "sha256:" + "a".repeat(64),
    runner_version: "runner-1",
    created_at: time(0),
  };
  await enter(
    page,
    async (route, path) => {
      const req = route.request();
      if (path === "/v1/instances") {
        submitted.push(req.postDataJSON());
        return route.fulfill({ status: 202, json: { resource } });
      }
      const params = new URL(req.url()).searchParams;
      expect(params.get("project_id")).toBe(project);
      const cursor = params.get("cursor");
      const isTemplate = path === "/v1/templates";
      expect([path, req.method()]).toEqual([
        isTemplate ? "/v1/templates" : "/v1/security-profiles",
        "GET",
      ]);
      if (cursor) expect(cursor).toBe("next-signed");
      const items = isTemplate
        ? [
            cursor
              ? template
              : { ...template, name: "another", template_version_id: project },
          ]
        : [
            {
              security_profile_id: project,
              name: "restricted",
              version: "4",
              created_at: time(0),
            },
          ];
      return route.fulfill({
        json: {
          tenant_id: tenant,
          project_id: project,
          cutoff: time(0),
          next_cursor: isTemplate && !cursor ? "next-signed" : null,
          items,
        },
      });
    },
    true,
    task,
    900,
  );
  await page.getByRole("button", { name: /创建实例/ }).click();
  await page.getByLabel("实例名称").fill("persistent-job");
  await page
    .getByRole("button", { name: "浏览模板目录" })
    .click({ timeout: 3000 });
  await page.getByRole("button", { name: "下一页模板" }).click();
  await page
    .getByRole("button", { name: /选择 python · v9007199254740993/ })
    .click();
  await expect(page.getByLabel("已批准模板版本 ID")).toHaveValue(instance);
  await expect(page.getByText(/此模板强制持续服务/)).toBeVisible();
  await page.getByRole("button", { name: "浏览安全策略目录" }).click();
  await page.getByRole("button", { name: /选择 restricted · v4/ }).click();
  await expect(page.getByLabel("已批准安全策略版本 ID")).toHaveValue(project);
  const ttl = page.getByLabel("计算租期（秒）");
  await expect(ttl).toHaveAttribute("max", "900");
  await expect(ttl).toHaveValue("");
  await ttl.fill("901");
  await page.getByRole("button", { name: "提交创建请求" }).click();
  expect(submitted).toHaveLength(0);
  await ttl.fill("800");
  await page.getByRole("button", { name: "提交创建请求" }).click();
  await expect.poll(() => submitted.length).toBe(1);
  expect(submitted[0]).toMatchObject({
    template_version_id: instance,
    security_profile_id: project,
    ttl_seconds: 800,
  });
});

test("instance search keeps its filter through paging and resets the cursor for a new term", async ({
  page,
}) => {
  await enter(page, async (_route, path) => {
    throw Error(path);
  });
  await expect(page.getByRole("button", { name: task.name })).toBeVisible();
  const calls: (string | null)[][] = [];
  await page.route("**/v1/instances?*", async (route) => {
    const q = new URL(route.request().url()).searchParams;
    expect(q.get("project_id")).toBe(project);
    calls.push([q.get("q"), q.get("after")]);
    const second = q.has("after");
    const item = second
      ? { ...task, id: session.principal_id, name: "ingest-two" }
      : { ...task, name: "ingest-one" };
    await route.fulfill({
      json: {
        items: q.get("q") === "absent" ? [] : q.has("q") ? [item] : [task],
        next_after: q.get("q") === "gest-" && !second ? instance : null,
      },
    });
  });
  const input = page.getByLabel("搜索名称或实例 ID");
  await input.fill("gest-");
  await input.press("Enter");
  await expect(page.getByRole("button", { name: "ingest-one" })).toBeVisible();
  await page.getByRole("button", { name: "读取下一页" }).click();
  await expect(page.getByRole("button", { name: "ingest-two" })).toBeVisible();
  await expect(page.getByRole("button", { name: "ingest-one" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "读取下一页" })).toHaveCount(0);
  await input.fill("absent");
  await input.press("Enter");
  await expect(page.getByText("没有匹配的实例")).toBeVisible();
  await page.getByRole("button", { name: "清除搜索" }).click();
  await expect(page.getByRole("button", { name: task.name })).toBeVisible();
  expect(calls).toEqual([
    ["gest-", null],
    ["gest-", instance],
    ["absent", null],
    [null, null],
  ]);
});

test("instance tags have their own version, maintenance notice and exact filter", async ({
  page,
}) => {
  let tags = ["blue"],
    version = 9007199254740993n;
  await enter(page, async (route, path) => {
    expect(path).toBe(`/v1/instances/${instance}/tags`);
    const req = route.request();
    expect(req.method()).toBe("PUT");
    expect(req.headers()["if-match"]).toBe(`"${version}"`);
    tags = req.postDataJSON().tags;
    version++;
    await route.fulfill({
      headers: { etag: `"${version}"` },
      json: {
        tenant_id: tenant,
        project_id: project,
        instance_id: instance,
        tag_set: { tags, version: String(version) },
        idempotency_expires_at: time(4200),
      },
    });
  });
  await page.route("**/v1/instances/*/details", (route) =>
    route.fulfill({
      json: {
        ...detail,
        instance: task,
        maintenance_impact: "PLATFORM_SAFE_MODE",
        tag_set: { version: String(version), tags },
        lifecycle_observation: { freshness: "HISTORICAL" },
      },
    }),
  );
  await page.getByRole("button", { name: resource.name, exact: true }).click();
  await expect(page.getByText(/平台处于安全模式，/)).toBeVisible();
  const input = page.getByLabel("实例标签", { exact: true });
  await expect(input).toHaveValue("blue");
  await input.fill("api, ci");
  await page.getByRole("button", { name: "保存标签" }).click();
  await expect(input).toHaveValue("api, ci");
  await expect(page.getByText(/回执已确认/)).toBeVisible();
  expect(tags).toEqual(["api", "ci"]);
  await page.getByLabel("按标签筛选").fill("ci");
  const requested = page.waitForRequest(
    (req) => new URL(req.url()).searchParams.get("tag") === "ci",
  );
  await page.getByRole("button", { name: "搜索实例" }).click();
  await requested;
});
