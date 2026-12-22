import type { ActionBody, ActionRow, NjEvent, Process, ProcRow, Severity } from "./api";

export const SEVERITY_ORDER: Record<Severity, number> = { critical: 0, high: 1, medium: 2, low: 3 };

export const STATUS_LABEL: Record<string, string> = {
  open: "Open",
  investigating: "Investigating",
  resolved: "Resolved",
  false_positive: "False positive",
};

export function basename(path: string) {
  const i = path.lastIndexOf("/");
  const name = i >= 0 ? path.slice(i + 1) : path;
  const app = path.match(/\/([^/]+)\.app\/Contents\/MacOS\/[^/]+$/);
  return app ? app[1] : name || path;
}

const timeFmt = new Intl.DateTimeFormat(undefined, { hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false });
const dateFmt = new Intl.DateTimeFormat(undefined, { day: "numeric", month: "short" });
const fullFmt = new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "medium" });

export function clock(iso: string | null | undefined) {
  if (!iso) return "";
  const d = new Date(iso);
  return isNaN(+d) ? iso : timeFmt.format(d);
}

export function dayAndClock(iso: string | null | undefined) {
  if (!iso) return "";
  const d = new Date(iso);
  if (isNaN(+d)) return iso;
  const today = new Date();
  const sameDay = d.toDateString() === today.toDateString();
  return sameDay ? timeFmt.format(d) : `${dateFmt.format(d)}, ${timeFmt.format(d)}`;
}

export function fullTime(iso: string | null | undefined) {
  if (!iso) return "";
  const d = new Date(iso);
  return isNaN(+d) ? iso : fullFmt.format(d);
}

export function ago(iso: string | null | undefined, now = Date.now()) {
  if (!iso) return "";
  const t = new Date(iso).getTime();
  if (isNaN(t)) return iso;
  const s = Math.round((now - t) / 1000);
  if (s < 45) return "just now";
  const m = Math.round(s / 60);
  if (m < 60) return `${m} min ago`;
  const h = Math.round(m / 60);
  if (h < 48) return `${h} h ago`;
  const d = Math.round(h / 24);
  return `${d} days ago`;
}

export function cmdline(args: string[] | undefined, path: string) {
  return args && args.length ? args.join(" ") : path;
}

export function signer(p: { signing_id: string | null; team_id: string | null; platform: boolean }) {
  if (p.platform) return "Apple platform binary";
  if (p.team_id) return `${p.signing_id ?? "signed"} (team ${p.team_id})`;
  if (p.signing_id) return p.signing_id;
  return "Unsigned";
}

export function procSigner(p: Process) {
  const s = p.signing;
  if (s.platform_binary) return "Apple platform binary";
  if (s.adhoc) return "Ad hoc signature";
  if (s.team_id) return `${s.signing_id ?? "signed"} (team ${s.team_id})`;
  if (s.signing_id) return s.signing_id;
  return "Unsigned";
}

export function userName(uid: number) {
  return uid === 0 ? "root" : `uid ${uid}`;
}

const KIND_LABEL: Record<string, string> = {
  exec: "Exec",
  fork: "Fork",
  exit: "Exit",
  file_create: "File create",
  file_write: "File write",
  file_rename: "File rename",
  file_delete: "File delete",
  signal: "Signal",
  process_access: "Process access",
  remote_thread: "Remote thread",
  persistence: "Persistence",
  auth: "Auth",
  privilege_change: "Privilege change",
  network: "Network",
  other: "Other",
};
export const EVENT_KINDS = Object.keys(KIND_LABEL);
export function kindLabel(k: string) {
  return KIND_LABEL[k] ?? k;
}

function str(v: unknown) {
  return typeof v === "string" ? v : v == null ? "" : String(v);
}

export function describeEvent(e: NjEvent): string {
  const t = e.target as Process | undefined;
  switch (e.kind) {
    case "exec":
      return cmdline(e.args as string[], t?.path ?? "");
    case "fork":
      return `forked pid ${(e.child as Process)?.pid}`;
    case "exit":
      return e.signal != null ? `killed by signal ${e.signal}` : `exited with status ${e.status}`;
    case "file_create":
    case "file_write":
    case "file_delete":
      return str(e.path);
    case "file_rename":
      return `${str(e.from)} renamed to ${str(e.to)}`;
    case "signal":
      return `sent signal ${e.signal} to ${t ? `${basename(t.path)} (pid ${t.pid})` : "a process"}`;
    case "process_access":
      return `${str(e.access)} on ${t ? `${basename(t.path)} (pid ${t.pid})` : "a process"}`;
    case "remote_thread":
      return `created a thread in ${t ? `${basename(t.path)} (pid ${t.pid})` : "a process"}`;
    case "persistence":
      return `${str(e.mechanism)}: ${str(e.item)}${e.program ? ` runs ${str(e.program)}` : ""}`;
    case "auth":
      return `${str(e.method)}${e.user ? ` as ${str(e.user)}` : ""} ${e.success ? "succeeded" : "failed"}`;
    case "privilege_change":
      return `${str(e.method)} from ${str(e.from_user) || "unknown"} to ${str(e.to_user) || "unknown"} ${e.success ? "succeeded" : "failed"}`;
    case "network":
      return `${str(e.direction)} ${str(e.protocol)} ${str(e.local)} with ${str(e.remote)}`;
    case "other":
      return str(e.name);
    default:
      return "";
  }
}

export function eventSubject(e: NjEvent) {
  if (e.kind === "exec") {
    const t = e.target as Process | undefined;
    return t ? basename(t.path) : basename(e.actor.path);
  }
  return basename(e.actor.path);
}

export function actionBody(a: ActionRow): ActionBody {
  if (a.action && typeof a.action === "object") return a.action;
  return { action: typeof a.action === "string" ? a.action : "unknown" };
}

export function actionTitle(b: ActionBody) {
  switch (b.action) {
    case "kill_process":
      return "Kill process";
    case "quarantine_file":
      return "Quarantine file";
    case "isolate_host":
      return "Isolate host";
    case "release_host":
      return "Release host";
    case "restore_file":
      return "Restore file";
    default:
      return b.action;
  }
}

export function actionTarget(b: ActionBody) {
  if (b.action === "kill_process") return `pid ${b.pid ?? "?"} (key ${b.key ?? "?"})`;
  if (b.action === "quarantine_file" || b.action === "restore_file") return str(b.path);
  return "";
}

export type ActionState = "waiting" | "delivered" | "succeeded" | "failed";
export function actionState(a: ActionRow): ActionState {
  if (a.ok === true) return "succeeded";
  if (a.ok === false) return "failed";
  if (a.delivered) return "delivered";
  return "waiting";
}

export const ACTION_STATE_LABEL: Record<ActionState, string> = {
  waiting: "Waiting for agent",
  delivered: "Delivered, no result yet",
  succeeded: "Succeeded",
  failed: "Failed",
};

export function procName(p: ProcRow | Process) {
  return basename(p.path);
}

export function plural(n: number, one: string, many = `${one}s`) {
  return `${n.toLocaleString()} ${n === 1 ? one : many}`;
}

export function tacticLabel(t: string | null | undefined) {
  if (!t) return "None";
  const s = t.replace(/_/g, " ");
  return s[0].toUpperCase() + s.slice(1);
}
