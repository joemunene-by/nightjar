export type Severity = "low" | "medium" | "high" | "critical";
export type AlertStatus = "open" | "investigating" | "resolved" | "false_positive";

export interface Host {
  name: string;
  os: string;
  agent_version: string;
  first_seen: string;
  last_seen: string;
  events: number;
  isolated?: boolean;
  open_alerts: number;
}

export interface Alert {
  id: number;
  host: string;
  rule: string;
  title: string;
  severity: Severity;
  tactic: string | null;
  techniques: string[];
  time: string;
  process: string;
  events: number[];
  summary: string;
  status: AlertStatus;
}

export interface Signing {
  signing_id: string | null;
  team_id: string | null;
  platform_binary: boolean;
  cdhash: string | null;
  adhoc?: boolean;
}

export interface Process {
  key: string;
  pid: number;
  ppid: number;
  parent: string | null;
  responsible: string | null;
  path: string;
  uid: number;
  euid: number;
  start_time: string | null;
  tty: string | null;
  signing: Signing;
}

export interface ProcRow {
  key: string;
  pid: number;
  ppid: number;
  parent: string | null;
  path: string;
  args: string[];
  cwd: string | null;
  uid: number;
  euid: number;
  signing_id: string | null;
  team_id: string | null;
  platform: boolean;
  started: string | null;
  exited: string | null;
  status: number | null;
  exec_from: string | null;
  replaced_by: string | null;
}

export interface TreeNode extends ProcRow {
  exec_chain: string[];
  children: TreeNode[];
}

export interface Tree {
  ancestors: ProcRow[];
  root: TreeNode;
}

export interface NjEvent {
  host: string;
  seq: number;
  time: string;
  actor: Process;
  kind: string;
  [field: string]: unknown;
}

export interface AlertDetail {
  alert: Alert;
  events: NjEvent[];
  tree: Tree | null;
}

export interface Rule {
  id: string;
  title: string;
  description: string;
  severity: Severity;
  tactic: string;
  techniques: string[];
  false_positives: string[];
  kind: "single" | "sequence" | "threshold";
}

export interface ActionBody {
  action: "kill_process" | "quarantine_file" | "isolate_host" | "release_host" | "restore_file" | string;
  id?: number;
  pid?: number;
  key?: string;
  path?: string;
  [field: string]: unknown;
}

export interface ActionRow {
  id: number;
  host: string;
  action: ActionBody | string | null;
  requested: string;
  delivered: string | null;
  result: string | null;
  ok: boolean | null;
}

export type ActionRequest =
  | { action: "kill_process"; key: string }
  | { action: "quarantine_file"; path: string }
  | { action: "isolate_host" }
  | { action: "release_host" }
  | { action: "restore_file"; quarantine: number };

const TOKEN_KEY = "nightjar.adminToken";

export class ApiError extends Error {
  constructor(
    public status: number,
    public serverMessage: string,
  ) {
    super(serverMessage || `HTTP ${status}`);
  }
}

let signOutHandler: (() => void) | null = null;
export function onUnauthorized(fn: () => void) {
  signOutHandler = fn;
}

export function getToken(): string | null {
  try {
    return sessionStorage.getItem(TOKEN_KEY);
  } catch {
    return memoryToken;
  }
}

let memoryToken: string | null = null;
export function setToken(token: string | null) {
  memoryToken = token;
  try {
    if (token) sessionStorage.setItem(TOKEN_KEY, token);
    else sessionStorage.removeItem(TOKEN_KEY);
  } catch {
    /* storage blocked; the in-memory copy lasts for this tab */
  }
}

export async function request<T>(method: string, path: string, body?: unknown, token = getToken()): Promise<T> {
  let res: Response;
  try {
    res = await fetch(path, {
      method,
      headers: {
        Authorization: `Bearer ${token ?? ""}`,
        ...(body === undefined ? {} : { "Content-Type": "application/json" }),
      },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch {
    throw new ApiError(0, "");
  }
  if (res.status === 401 && signOutHandler && token === getToken()) signOutHandler();
  if (!res.ok) {
    let msg = "";
    try {
      msg = (await res.json()).error ?? "";
    } catch {
      /* body was not JSON */
    }
    throw new ApiError(res.status, msg);
  }
  if (res.status === 204) return undefined as T;
  const text = await res.text();
  return (text ? JSON.parse(text) : undefined) as T;
}

export const api = {
  hosts: () => request<Host[]>("GET", "/api/v1/hosts"),
  alerts: (q: { host?: string; status?: string; limit?: number } = {}) =>
    request<Alert[]>("GET", `/api/v1/alerts${qs(q)}`),
  alert: (id: number | string) => request<AlertDetail>("GET", `/api/v1/alerts/${id}`),
  setAlertStatus: (id: number, status: AlertStatus) =>
    request<void>("PATCH", `/api/v1/alerts/${id}`, { status }),
  hostEvents: (host: string, q: { kind?: string; limit?: number } = {}) =>
    request<NjEvent[]>("GET", `/api/v1/hosts/${enc(host)}/events${qs(q)}`),
  processEvents: (host: string, key: string) =>
    request<NjEvent[]>("GET", `/api/v1/hosts/${enc(host)}/processes/${enc(key)}/events`),
  rules: () => request<Rule[]>("GET", "/api/v1/rules"),
  actions: (host: string) => request<ActionRow[]>("GET", `/api/v1/hosts/${enc(host)}/actions`),
  requestAction: (host: string, req: ActionRequest) =>
    request<{ id: number }>("POST", `/api/v1/hosts/${enc(host)}/actions`, req),
};

function enc(s: string) {
  return encodeURIComponent(s);
}

function qs(q: Record<string, string | number | undefined>) {
  const p = new URLSearchParams();
  for (const [k, v] of Object.entries(q)) if (v !== undefined && v !== "") p.set(k, String(v));
  const s = p.toString();
  return s ? `?${s}` : "";
}

export function describeError(e: unknown): string {
  if (!(e instanceof ApiError)) return "Something went wrong in the console. Reload the page and try again.";
  if (e.status === 0) return "Could not reach the Nightjar server. Check that it is running, then retry.";
  if (e.status === 401) return "The server rejected the admin token. Sign in again.";
  if (e.status === 404) return "The server has no record of this. It may have been removed, or the link is wrong.";
  if (e.status === 409) {
    if (/already exited/.test(e.serverMessage)) return "That process has already exited, so there is nothing to stop.";
    if (/replaced by exec/.test(e.serverMessage))
      return "That process image was replaced by exec. Stop the newer image in the tree instead.";
    return "The server refused the request because the target changed. Refresh and try again.";
  }
  if (e.status === 400) {
    if (/path must be absolute/.test(e.serverMessage)) return "Enter an absolute file path, starting with a slash.";
    return "The server did not accept that request. Check the values and try again.";
  }
  return "The server hit an internal error. Check the server log, then retry.";
}
