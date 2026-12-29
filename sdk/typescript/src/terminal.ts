import WebSocket from "ws";
import { abortable, createSandboxFetch, SandboxTransportError, validatedBaseUrl } from "./transport.js";
import type { TransportOptions } from "./transport.js";

const PTY = { path: "terminal-sessions", protocol: "knotsandbox.terminal.v1",
  header: "X-Terminal-Ticket", ticket: /^kst1\.[A-Za-z0-9_-]{43}$/ };
const PORT = { path: "port-sessions", protocol: "knotsandbox.port.v1",
  header: "X-Port-Ticket", ticket: /^ksp1\.[A-Za-z0-9_-]{43}$/ };
const IO_TIMEOUT_MS = 5000;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const timestamp = (v: unknown) => typeof v === "string" &&
  /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d)$/.test(v) ? Date.parse(v) : NaN;
const between = (value: number, max: number) => Number.isSafeInteger(value) && value >= 1 && value <= max;

export interface TerminalOptions {
  instanceId: string;
  ifMatch: string;
  idempotencyKey: string;
  durationSeconds: number;
  onOutput: (bytes: Uint8Array) => void | Promise<void>;
  signal?: AbortSignal;
}

export type TerminalClosure = "peer_closed" | "interrupted" | "client_closed" | "aborted" | "expired"
  | "invalid_output" | "consumer_failed" | "slow_consumer";
export interface TerminalSession {
  readonly sessionId: string;
  /** A transport outcome only. Never infer guest exit or resource release. */
  readonly closed: Promise<TerminalClosure>;
  write(input: Uint8Array): Promise<void>;
  resize(cols: number, rows: number): Promise<void>;
  close(): void;
}

export interface PortSessionOptions extends TerminalOptions {
  approvalId: string;
  port: number;
}

export interface PortSession extends Omit<TerminalSession, "resize"> {
  /** Finish writing once. Output continues until the peer closes. */
  end(): Promise<void>;
}

export class TerminalError extends Error {
  constructor(public readonly code: string, public readonly outcomeUnknown: boolean,
              public readonly status?: number) {
    super(code);
    this.name = "TerminalError";
  }
}

async function readTicket(response: Response, durationSeconds: number, pattern: RegExp) {
  const invalid = () => new TerminalError("INVALID_TERMINAL_TICKET", true);
  if (response.status !== 201) {
    throw new TerminalError("TERMINAL_TICKET_REJECTED", response.status < 400 || response.status >= 500, response.status);
  }
  if (response.headers.get("content-type")?.split(";")[0]?.trim() !== "application/json" ||
      !response.headers.get("cache-control")?.split(",").some(v => v.trim().toLowerCase() === "no-store")) {
    throw invalid();
  }
  const data: unknown = await response.json().catch(() => { throw invalid(); });
  if (typeof data !== "object" || data === null ||
      !("session_id" in data) || typeof data.session_id !== "string" || !UUID.test(data.session_id) ||
      !("ticket" in data) || typeof data.ticket !== "string" || !pattern.test(data.ticket) ||
      !("ticket_expires_at" in data) || !("expires_at" in data)) throw invalid();
  const ticketUntil = timestamp(data.ticket_expires_at), until = timestamp(data.expires_at);
  const now = Date.now();
  if (!(now < ticketUntil && ticketUntil <= until && ticketUntil <= now + 30000 &&
        until <= now + durationSeconds * 1000)) throw invalid();
  return { sessionId: data.session_id, ticket: data.ticket, ticketUntil, until };
}

/** Ticket, bearer and WebSocket are private to this single attempt. */
export async function openTerminal(transport: TransportOptions, options: TerminalOptions): Promise<TerminalSession> {
  const { control, ...stream } = await connect(transport, options);
  return { ...stream, async resize(cols, rows) {
    if (!between(cols, 4096) || !between(rows, 4096)) throw new TerminalError("INVALID_TERMINAL_INPUT", false);
    return control(JSON.stringify({ type: "resize", cols, rows }));
  } };
}

/** One approved guest loopback port. The gateway binds it to this instance and launch. */
export async function openPortSession(transport: TransportOptions, options: PortSessionOptions): Promise<PortSession> {
  const { approvalId, port } = options;
  if (typeof approvalId !== "string" || !UUID.test(approvalId) || !between(port, 65535) || port < 1024) {
    throw new TerminalError("INVALID_TERMINAL_REQUEST", false);
  }
  const { control, ...stream } = await connect(transport, options, { approval_id: approvalId, port });
  return { ...stream, end: () => control(JSON.stringify({ type: "end" }), true) };
}

async function connect(transport: TransportOptions, options: TerminalOptions, target?: { approval_id: string; port: number }) {
  const mode = target ? PORT : PTY;
  const settings = { ...transport, maxAttempts: 1, maxResponseBytes: Math.min(transport.maxResponseBytes ?? 16384, 16384) };
  let base: URL;
  try { base = validatedBaseUrl(settings); }
  catch { throw new TerminalError("INVALID_TERMINAL_REQUEST", false); }
  const { tenantId, tokenProvider } = settings;
  const { instanceId, ifMatch, idempotencyKey, durationSeconds, onOutput, signal } = options;
  if (/[?#]/.test(base.href) || typeof instanceId !== "string" || !UUID.test(instanceId) ||
      typeof ifMatch !== "string" || !/^"[1-9][0-9]*"$/.test(ifMatch) ||
      typeof idempotencyKey !== "string" || !/^[\x21-\x7e]{1,128}$/.test(idempotencyKey) ||
      typeof onOutput !== "function" || !between(durationSeconds, 3600)) {
    throw new TerminalError("INVALID_TERMINAL_REQUEST", false);
  }
  const url = new URL(base.href.replace(/\/$/, "") + "/v1/instances/" + instanceId + "/" + mode.path);
  const send = createSandboxFetch(settings);
  if (signal?.aborted) throw new TerminalError("TERMINAL_CANCELLED", false);
  const deadline = performance.now() + (settings.totalTimeoutMs ?? 20000);
  const response = await send(new Request(url, {
    method: "POST", headers: { "Content-Type": "application/json", "If-Match": ifMatch,
      "Idempotency-Key": idempotencyKey },
    body: JSON.stringify({ ...target, duration_seconds: durationSeconds }), signal: signal ?? null,
  })).catch(error => {
    const unknown = !(error instanceof SandboxTransportError) || error.outcomeUnknown || error.code === "BODY_LIMIT_EXCEEDED";
    throw new TerminalError(signal?.aborted ? "TERMINAL_CANCELLED" : "TERMINAL_TICKET_FAILED", unknown);
  });
  const { sessionId, ticket, ticketUntil, until } = await readTicket(response, durationSeconds, mode.ticket);
  url.protocol = base.protocol === "https:" ? "wss:" : "ws:";
  url.pathname += "/" + sessionId + "/connect";
  const budget = Math.min(settings.requestTimeoutMs ?? 5000, deadline - performance.now(), ticketUntil - Date.now());
  if (budget <= 0) throw new TerminalError("TERMINAL_CONNECT_TIMEOUT", false);
  const connectBy = performance.now() + budget;
  const timeout = new AbortController();
  const timer = setTimeout(() => timeout.abort(), budget);
  const opening = signal ? AbortSignal.any([signal, timeout.signal]) : timeout.signal;
  const cancelled = (sent: boolean) =>
    new TerminalError(signal?.aborted ? "TERMINAL_CANCELLED" : "TERMINAL_CONNECT_TIMEOUT", sent);
  try {
    let token: string;
    try {
      opening.throwIfAborted();
      token = await abortable(tokenProvider.getToken({ forceRefresh: false, signal: opening }), opening);
    } catch {
      if (opening.aborted) throw cancelled(false);
      throw new TerminalError("TERMINAL_IDENTITY_FAILED", false);
    }
    if (opening.aborted || Date.now() >= ticketUntil || performance.now() >= connectBy) throw cancelled(false);
    if (typeof token !== "string" || !/^[\x21-\x7e]{1,16384}$/.test(token)) {
      throw new TerminalError("TERMINAL_IDENTITY_FAILED", false);
    }
    let socket: WebSocket;
    try {
      socket = new WebSocket(url, mode.protocol, {
        followRedirects: false, perMessageDeflate: false, rejectUnauthorized: true,
        maxPayload: 65536, maxFragments: 1024, maxBufferedChunks: 1024,
        headers: { Authorization: "Bearer " + token, "X-Tenant-ID": tenantId, [mode.header]: ticket },
      });
    } catch { throw new TerminalError("TERMINAL_CONNECT_FAILED", true); }
    return await new Promise<ReturnType<typeof session>>((resolve, reject) => {
      const fail = (error: TerminalError) => {
        reject(error);
        socket.terminate();
      };
      const abort = () => fail(cancelled(true));
      const failed = () => fail(new TerminalError("TERMINAL_CONNECT_FAILED", true));
      opening.addEventListener("abort", abort, { once: true });
      socket.on("error", failed);
      socket.once("close", failed);
      socket.once("unexpected-response", (_, res) => {
        const status = res.statusCode;
        fail(new TerminalError("TERMINAL_UPGRADE_REJECTED", !status || status < 400 || status >= 500, status));
        res.destroy();
      });
      socket.once("open", () => {
        if (opening.aborted || Date.now() >= until || performance.now() >= connectBy) return abort();
        if (socket.protocol !== mode.protocol) return failed();
        opening.removeEventListener("abort", abort);
        socket.off("error", failed).off("close", failed);
        resolve(session(socket, sessionId, until, onOutput, signal));
      });
      socket.once("close", () => opening.removeEventListener("abort", abort));
    });
  } finally {
    clearTimeout(timer);
  }
}

function session(socket: WebSocket, sessionId: string, until: number,
                 onOutput: TerminalOptions["onOutput"], signal?: AbortSignal) {
  let complete!: (result: TerminalClosure) => void;
  const closed = new Promise<TerminalClosure>(done => { complete = done; });
  const abort = () => finish("aborted");
  const timer = setTimeout(() => finish("expired"), until - Date.now());
  let ended = false;
  let failWrite: (() => void) | undefined;
  const pending: Uint8Array[] = [];
  let pendingBytes = 0;
  let peerClosed = false;
  let consuming = false;
  let consumerTimer: ReturnType<typeof setTimeout> | undefined;
  function finish(result: TerminalClosure) {
    if (ended) return;
    ended = true;
    clearTimeout(timer);
    clearTimeout(consumerTimer);
    pending.length = 0;
    signal?.removeEventListener("abort", abort);
    failWrite?.();
    socket.terminate();
    complete(result);
  }
  signal?.addEventListener("abort", abort, { once: true });
  socket.on("error", () => finish("interrupted"));
  socket.once("close", code => {
    if (code !== 1000 && code !== 1005) return finish("interrupted");
    peerClosed = true;
    if (!consuming) finish("peer_closed");
  });
  async function drain() {
    consuming = true;
    socket.pause();
    try {
      while (!ended && pending.length) {
        const bytes = pending.shift()!;
        // A sink may transfer the ArrayBuffer to a worker and detach it here.
        const size = bytes.byteLength;
        consumerTimer = setTimeout(() => finish("slow_consumer"), IO_TIMEOUT_MS);
        await onOutput(bytes);
        clearTimeout(consumerTimer);
        pendingBytes -= size;
      }
    } catch { finish("consumer_failed"); }
    consuming = false;
    if (!ended) {
      if (peerClosed) finish("peer_closed");
      else socket.resume();
    }
  }
  socket.on("message", (data, binary) => {
    if (ended) return;
    if (!binary || !Buffer.isBuffer(data)) return finish("invalid_output");
    // pause() stops new socket reads, but an existing read can contain many messages.
    if (pending.length >= 64 || pendingBytes + data.length > 131072) return finish("slow_consumer");
    pendingBytes += data.length;
    pending.push(new Uint8Array(data));
    if (!consuming) void drain();
  });
  let inputEnded = false;
  async function send(data: Uint8Array | string, last = false) {
    if (inputEnded || ended || socket.readyState !== WebSocket.OPEN) throw new TerminalError("TERMINAL_CLOSED", false);
    if (failWrite) throw new TerminalError("TERMINAL_WRITE_BUSY", false);
    if (last) inputEnded = true;
    return new Promise<void>((done, fail) => {
      const timeout = setTimeout(() => finish("interrupted"), IO_TIMEOUT_MS);
      const failed = () => {
        clearTimeout(timeout);
        failWrite = undefined;
        fail(new TerminalError("TERMINAL_WRITE_FAILED", true));
      };
      failWrite = failed;
      try {
        socket.send(data, error => {
          if (failWrite !== failed) return;
          if (error) return finish("interrupted");
          clearTimeout(timeout);
          failWrite = undefined;
          done();
        });
      } catch { finish("interrupted"); }
    });
  }
  return {
    sessionId, closed,
    async write(input: Uint8Array) {
      if (!(input instanceof Uint8Array) || !between(input.byteLength, 32768)) {
        throw new TerminalError("INVALID_TERMINAL_INPUT", false);
      }
      return send(new Uint8Array(input));
    },
    control: send,
    close() { finish("client_closed"); },
  };
}
