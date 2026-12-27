import { useEffect, useRef, useState, type KeyboardEvent } from "react";
import { Terminal } from "@xterm/headless";
import { UUID, type Schema, type Session } from "./api.ts";
import "./terminal.css";

const sizes = {
  "80x24": [80, 24],
  "100x30": [100, 30],
  "120x36": [120, 36],
} as const;
type Size = keyof typeof sizes;
const messages: Record<number, string> = {
  4403: "会话、权限或有效期不足，请核对登录和授权。",
  4408: "终端已到期。",
  4409: "实例状态或版本已变化，请刷新详情。",
  4429: "连接容量不足，请稍后核对实例状态。",
};
const failed = "连接异常。请先查看实例状态和操作事件。";
const keys: Record<string, string> = {
  Enter: "\r",
  Backspace: "\x7f",
  Escape: "\x1b",
  ArrowLeft: "\x1b[D",
  ArrowRight: "\x1b[C",
  ArrowDown: "\x1b[B",
  ArrowUp: "\x1b[A",
  Home: "\x1b[H",
  End: "\x1b[F",
  Delete: "\x1b[3~",
};

function encodeKey(e: KeyboardEvent) {
  if (e.metaKey || e.altKey || e.nativeEvent.isComposing) return;
  if (e.ctrlKey)
    return /^[a-z]$/i.test(e.key)
      ? String.fromCharCode(e.key.toUpperCase().charCodeAt(0) - 64)
      : undefined;
  if (Object.hasOwn(keys, e.key)) return keys[e.key];
  if (Array.from(e.key).length === 1) return e.key;
}

// Only read terminal cells. Never attach the parser to the DOM, subscribe to
// host actions, or forward device responses, titles, links or clipboard data.
function snapshot(term: Terminal) {
  const active = term.buffer.active;
  const lines = [];
  for (let row = 0; row < term.rows; row++) {
    const line = active.getLine(active.baseY + row);
    if (row === active.cursorY) {
      lines.push(
        (line?.translateToString(false, 0, active.cursorX) ?? "") +
          "▏" +
          (line?.translateToString(true, active.cursorX) ?? ""),
      );
    } else lines.push(line?.translateToString(true) ?? "");
  }
  return lines.join("\n");
}

type Link = {
  socket: WebSocket;
  term: Terminal;
  ready: boolean;
  resize: (size: Size) => void;
  stop: () => void;
};

export default function InteractiveTerminal({
  instance,
  session,
}: {
  instance: Schema["Instance"];
  session: Session;
}) {
  const [consent, acknowledge] = useState(false);
  const [seconds, duration] = useState("45");
  const [size, setSize] = useState<Size>("80x24");
  const [status, report] = useState("未连接");
  const [active, setActive] = useState(false);
  const [output, display] = useState("");
  const screen = useRef<HTMLPreElement>(null);
  const link = useRef<Link | null>(null);
  const eligible =
    instance.observed_state === "RUNNING" &&
    instance.desired_state === "RUNNING" &&
    instance.slot_held === false &&
    instance.active_operation_id === null &&
    UUID.test(instance.id) &&
    Number.isSafeInteger(instance.spec_version) &&
    instance.spec_version > 0;
  useEffect(() => {
    function leave() {
      link.current?.stop();
    }
    window.addEventListener("pagehide", leave);
    return () => {
      window.removeEventListener("pagehide", leave);
      leave();
    };
  }, []);
  function send(text: string) {
    const current = link.current;
    if (!current?.ready || !text) return;
    if (
      current.socket.readyState !== WebSocket.OPEN ||
      current.socket.bufferedAmount > 32768
    ) {
      current.stop();
      return;
    }
    try {
      current.socket.send(new TextEncoder().encode(text));
    } catch {
      current.stop();
    }
  }
  function connect() {
    if (link.current || !eligible || !consent) return;
    acknowledge(false);
    display("");
    const [cols, rows] = sizes[size];
    const url = new URL("/auth/terminal", location.origin);
    url.protocol = "wss:";
    let socket: WebSocket;
    let term: Terminal;
    try {
      term = new Terminal({
        allowProposedApi: true,
        cols,
        rows,
        scrollback: 0,
        logLevel: "off",
      });
      socket = new WebSocket(url, "knotsandbox.console.v1");
    } catch {
      report(failed);
      return;
    }
    socket.binaryType = "arraybuffer";
    let queued = 0,
      frames = 0,
      paint = 0;
    function finish(message: string) {
      if (link.current?.socket !== socket) return;
      link.current = null;
      clearTimeout(timer);
      cancelAnimationFrame(paint);
      socket.close();
      term.dispose();
      display("");
      setActive(false);
      report(message);
    }
    const timer = window.setTimeout(() => finish(failed), 20000);
    const state: Link = {
      socket,
      term,
      ready: false,
      stop: () => finish("已断开。请核对实例状态和操作事件。"),
      resize: (next) => {
        if (!state.ready || link.current !== state) return;
        const [cols, rows] = sizes[next];
        try {
          if (
            socket.readyState !== WebSocket.OPEN ||
            socket.bufferedAmount > 32768
          )
            return finish(failed);
          term.resize(cols, rows);
          socket.send(JSON.stringify({ type: "resize", cols, rows }));
          display(snapshot(term));
        } catch {
          finish(failed);
        }
      },
    };
    link.current = state;
    setActive(true);
    report("正在连接…");
    socket.onopen = () => {
      if (link.current !== state) return;
      try {
        if (socket.protocol !== "knotsandbox.console.v1") return finish(failed);
        socket.send(
          JSON.stringify({
            type: "start",
            tenant_id: session.tenant_id,
            principal_id: session.principal_id,
            csrf_token: session.csrf_token,
            instance_id: instance.id,
            confirm_stop_instance_id: instance.id,
            spec_version: instance.spec_version,
            idempotency_key: crypto.randomUUID(),
            duration_seconds: Number(seconds),
          }),
        );
      } catch {
        finish(failed);
      }
    };
    socket.onmessage = ({ data }) => {
      if (link.current !== state) return;
      if (!state.ready) {
        if (data !== '{"type":"ready"}') return finish(failed);
        clearTimeout(timer);
        state.ready = true;
        report("通道已连接，等待来宾响应");
        state.resize(size);
        screen.current?.focus();
        return;
      }
      if (
        !(data instanceof ArrayBuffer) ||
        !data.byteLength ||
        data.byteLength > 65536 ||
        queued + data.byteLength > 131072 ||
        frames >= 64
      )
        return finish(failed);
      queued += data.byteLength;
      frames++;
      try {
        term.write(new Uint8Array(data), () => {
          queued -= data.byteLength;
          frames--;
          if (link.current !== state || paint) return;
          paint = requestAnimationFrame(() => {
            paint = 0;
            if (link.current === state) {
              display(snapshot(term));
              report("已收到来宾输出");
            }
          });
        });
      } catch {
        finish(failed);
      }
    };
    socket.onerror = () => finish(failed);
    socket.onclose = ({ code }) =>
      finish(
        messages[code] ??
          (code === 1000 ? "通道已关闭，请核对实例事件。" : failed),
      );
  }
  return (
    <section className="terminal-pane">
      <h3>交互终端</h3>
      <p>
        此连接独占执行槽。断线、切换页面、到期或撤权时，若无法确认进程退出，系统可能停止整个实例。连接关闭后请从实例和事件核对回收结果。
      </p>
      {!eligible && <p role="alert">仅可连接正在运行且执行槽空闲的实例。</p>}
      <div className="row">
        <label>
          连接时长
          <select
            value={seconds}
            disabled={active}
            onChange={(e) => duration(e.target.value)}
          >
            {[30, 45, 60, 120, 300].map((n) => (
              <option value={n} key={n}>
                {n} 秒
              </option>
            ))}
          </select>
        </label>
        <label>
          终端尺寸
          <select
            value={size}
            disabled={active && !link.current?.ready}
            onChange={(e) => {
              const next = e.target.value as Size;
              setSize(next);
              link.current?.resize(next);
            }}
          >
            {Object.keys(sizes).map((v) => (
              <option value={v} key={v}>
                {v}
              </option>
            ))}
          </select>
        </label>
        {active ? (
          <button className="danger" onClick={() => link.current?.stop()}>
            断开终端
          </button>
        ) : (
          <>
            <label>
              <input
                type="checkbox"
                checked={consent}
                disabled={!eligible}
                onChange={(e) => acknowledge(e.target.checked)}
              />
              我确认连接 {instance.name} 并接受整机停机风险
            </label>
            <button disabled={!eligible || !consent} onClick={connect}>
              连接终端
            </button>
          </>
        )}
      </div>
      <p role="status">{status}</p>
      {active && (
        <>
          <p className="muted fine">
            以下是非可信来宾输出。点击屏幕后用键盘输入，支持方向键和 Ctrl+C。Tab
            键保留用于页面导航。
          </p>
          <pre
            ref={screen}
            aria-label="终端屏幕"
            role="textbox"
            aria-multiline="true"
            tabIndex={0}
            onKeyDown={(e) => {
              const text = encodeKey(e);
              if (text) {
                e.preventDefault();
                send(text);
              }
            }}
            onCompositionEnd={(e) => send(e.data)}
          >
            {output}
          </pre>
          <div className="row">
            {[
              ["发送 Tab", "\t"],
              ["中断 Ctrl+C", "\x03"],
              ["发送 Ctrl+D", "\x04"],
            ].map(([label, value]) => (
              <button
                key={label}
                disabled={!link.current?.ready}
                onClick={() => {
                  send(value!);
                  screen.current?.focus();
                }}
              >
                {label}
              </button>
            ))}
          </div>
        </>
      )}
    </section>
  );
}
