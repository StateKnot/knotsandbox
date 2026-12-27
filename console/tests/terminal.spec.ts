import { test, expect, type Page } from "@playwright/test";
import {
  tenant,
  project,
  instance,
  principal,
  session,
  resource,
  caps,
  detail,
} from "./browser-fixtures.ts";

async function enter(page: Page, enabled: unknown, running = true) {
  const current = {
    ...resource,
    slot_held: false,
    observed_state: running ? "RUNNING" : "STOPPED",
  };
  await page.route("**/auth/session", (r) => r.fulfill({ json: session }));
  await page.route("**/v1/**", (route) => {
    const path = new URL(route.request().url()).pathname;
    expect(route.request().method()).toBe("GET");
    if (path === "/v1/capabilities")
      return route.fulfill({
        json: {
          ...caps,
          api_features: { ...caps.api_features, terminal_sessions: enabled },
        },
      });
    if (path === "/v1/instances")
      return route.fulfill({ json: { items: [current], next_after: null } });
    if (path === "/v1/instances/" + instance + "/details")
      return route.fulfill({ json: { ...detail, instance: current } });
    return route.fulfill({ status: 404 });
  });
  await page.goto("/");
  await page.getByLabel("项目 ID", { exact: true }).fill(project);
  await page.getByRole("button", { name: "进入项目", exact: true }).click();
  await page.getByRole("button", { name: resource.name, exact: true }).click();
  await page.getByRole("tab", { name: "执行与输出" }).waitFor();
}
test("terminal requires explicit capability and a free running instance", async ({
  page,
}) => {
  await enter(page, "true");
  await expect(page.getByRole("tab", { name: "交互终端" })).toHaveCount(0);
  await enter(page, true, false);
  await page.getByRole("tab", { name: "交互终端" }).click();
  await expect(page.getByRole("button", { name: "连接终端" })).toBeDisabled();
});

test("terminal binds consent, exchanges bytes without executing output and closes on navigation", async ({
  page,
}) => {
  let opens = 0,
    closed = 0;
  const controls: unknown[] = [];
  const input: Buffer[] = [];
  await page.routeWebSocket("**/auth/terminal", (socket) => {
    opens++;
    expect(socket.url()).toBe("wss://127.0.0.1:4173/auth/terminal");
    socket.onClose(() => {
      closed++;
    });
    socket.onMessage((message) => {
      if (typeof message !== "string") {
        input.push(message);
        return;
      }
      const frame = JSON.parse(message);
      controls.push(frame);
      if (frame.type === "start") {
        socket.send('{"type":"ready"}');
        socket.send(
          Buffer.from(
            "\x1b[31m$ <img src=x onerror=alert(1)>\x1b[0m\x1b]52;c;SGVsbG8=\x07",
          ),
        );
      }
    });
  });
  await enter(page, true);
  await page.getByRole("tab", { name: "交互终端" }).click();
  const button = page.getByRole("button", { name: "连接终端" });
  await expect(button).toBeDisabled();
  expect(opens).toBe(0);
  await page.getByRole("checkbox", { name: /整机停机/ }).check();
  await button.click();
  const screen = page.getByLabel("终端屏幕");
  await expect(screen).toContainText("<img src=x onerror=alert(1)>");
  await expect(screen.locator("img")).toHaveCount(0);
  await expect(screen).not.toContainText("SGVsbG8");
  expect(controls[0]).toEqual({
    type: "start",
    instance_id: instance,
    confirm_stop_instance_id: instance,
    tenant_id: tenant,
    principal_id: principal,
    spec_version: 7,
    csrf_token: session.csrf_token,
    idempotency_key: expect.stringMatching(/^[a-f0-9-]{36}$/),
    duration_seconds: 45,
  });
  await page.getByLabel("终端尺寸").selectOption("120x36");
  await expect
    .poll(() => controls.at(-1))
    .toEqual({ type: "resize", cols: 120, rows: 36 });
  await screen.click();
  await page.keyboard.type("pwd");
  await page.keyboard.press("Enter");
  await page.keyboard.press("Control+c");
  await expect.poll(() => Buffer.concat(input).toString()).toBe("pwd\r\x03");
  await page.getByRole("tab", { name: "详情与安全" }).click();
  await expect.poll(() => closed).toBe(1);
  await page.getByRole("tab", { name: "交互终端" }).click();
  await expect(button).toBeDisabled();
  expect(opens).toBe(1);
  expect(
    await page.evaluate(() => JSON.stringify([localStorage, sessionStorage])),
  ).not.toContain("onerror=alert");
});

test("terminal refuses text from the guest and never reconnects", async ({
  page,
}) => {
  let opens = 0;
  await page.routeWebSocket("**/auth/terminal", (socket) => {
    opens++;
    socket.onMessage(() =>
      socket.send("unexpected control and sensitive detail"),
    );
  });
  await enter(page, true);
  await page.getByRole("tab", { name: "交互终端" }).click();
  await page.getByRole("checkbox", { name: /整机停机/ }).check();
  await page.getByRole("button", { name: "连接终端" }).click();
  await expect(page.getByText(/连接异常/)).toBeVisible();
  await expect(page.locator("body")).not.toContainText("sensitive detail");
  expect(opens).toBe(1);
});
