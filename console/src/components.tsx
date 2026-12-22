import { useState } from "preact/hooks";
import type { ActionRequest, ActionRow, NjEvent, ProcRow, Tree, TreeNode } from "./api";
import { api, ApiError, describeError } from "./api";
import {
  ACTION_STATE_LABEL,
  actionBody,
  actionState,
  actionTarget,
  actionTitle,
  basename,
  clock,
  cmdline,
  dayAndClock,
  describeEvent,
  eventSubject,
  kindLabel,
  signer,
} from "./format";
import { Button, Dialog, Time } from "./ui";

export function ProcessTree(props: { tree: Tree; selected: string; onSelect: (p: ProcRow) => void }) {
  const { tree } = props;
  const chain = (i: number): preact.JSX.Element =>
    i < tree.ancestors.length ? (
      <li key={tree.ancestors[i].key}>
        <NodeRow p={tree.ancestors[i]} role="ancestor" selected={props.selected} onSelect={props.onSelect} />
        <ul>{chain(i + 1)}</ul>
      </li>
    ) : (
      <NodeView node={tree.root} isRoot selected={props.selected} onSelect={props.onSelect} />
    );
  return (
    <ul class="tree" aria-label="Process tree">
      {chain(0)}
    </ul>
  );
}

function NodeView(props: { node: TreeNode; isRoot?: boolean; selected: string; onSelect: (p: ProcRow) => void }) {
  const { node } = props;
  return (
    <li key={node.key}>
      <NodeRow p={node} chain={node.exec_chain} role={props.isRoot ? "root" : "child"} selected={props.selected} onSelect={props.onSelect} />
      {node.children.length > 0 && (
        <ul>
          {node.children.map((c) => (
            <NodeView node={c} key={c.key} selected={props.selected} onSelect={props.onSelect} />
          ))}
        </ul>
      )}
    </li>
  );
}

function NodeRow(props: { p: ProcRow; chain?: string[]; role: "ancestor" | "root" | "child"; selected: string; onSelect: (p: ProcRow) => void }) {
  const { p } = props;
  const unsigned = !p.platform && !p.signing_id;
  const state = p.exited ? (p.status != null ? `exited ${p.status}` : "exited") : "running";
  return (
    <button
      type="button"
      class={`node node-${props.role}${props.selected === p.key ? " selected" : ""}`}
      aria-pressed={props.selected === p.key}
      onClick={() => props.onSelect(p)}
    >
      <span class="node-line">
        <span class="node-name">{basename(p.path)}</span>
        <span class="node-meta mono num">pid {p.pid}</span>
        {props.role === "root" && <span class="node-flag">Alerting process</span>}
        <span class={`node-meta${unsigned ? " node-unsigned" : ""}`}>{signer(p)}</span>
        <span class="node-meta">{state}</span>
      </span>
      <span class="node-cmd mono">{cmdline(p.args, p.path)}</span>
      {props.chain && props.chain.length > 0 && (
        <span class="node-chain">Exec chain: {[...props.chain, p.path].map((c) => basename(c)).join(", then ")}</span>
      )}
    </button>
  );
}

export function EventList(props: { events: NjEvent[]; highlightKey?: string; showDate?: boolean }) {
  const [open, setOpen] = useState<Set<number>>(new Set());
  return (
    <ol class="events">
      {props.events.map((e, i) => {
        const isOpen = open.has(i);
        return (
          <li key={`${e.seq}-${e.time}-${i}`} class={isOpen ? "open" : undefined}>
            <button
              type="button"
              class="event-row"
              aria-expanded={isOpen}
              onClick={() =>
                setOpen((s) => {
                  const n = new Set(s);
                  if (n.has(i)) n.delete(i);
                  else n.add(i);
                  return n;
                })
              }
            >
              <time class="event-time num mono" dateTime={e.time}>
                {props.showDate ? dayAndClock(e.time) : clock(e.time)}
              </time>
              <span class={`event-kind kind-${e.kind}`}>{kindLabel(e.kind)}</span>
              <span class="event-subject">
                {eventSubject(e)} <span class="muted mono num">{e.actor.pid}</span>
              </span>
              <span class="event-desc mono">{describeEvent(e)}</span>
            </button>
            {isOpen && <pre class="event-json mono">{JSON.stringify(e, null, 2)}</pre>}
          </li>
        );
      })}
    </ol>
  );
}

export interface ActionSpec {
  request: ActionRequest;
  title: string;
  confirmLabel: string;
  body: preact.ComponentChildren;
  typeToConfirm?: string;
}

export function ActionDialog(props: { host: string; spec: ActionSpec | null; onClose: () => void; onQueued: (id: number) => void }) {
  const [typed, setTyped] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [queued, setQueued] = useState<number | null>(null);
  const spec = props.spec;

  const close = () => {
    if (busy) return;
    setTyped("");
    setError(null);
    setQueued(null);
    props.onClose();
  };

  const confirm = async () => {
    if (!spec) return;
    setBusy(true);
    setError(null);
    try {
      const r = await api.requestAction(props.host, spec.request);
      setQueued(r.id);
      props.onQueued(r.id);
    } catch (e) {
      if (e instanceof ApiError && e.status === 404 && spec.request.action !== "kill_process")
        setError("This server does not accept response actions yet. Update the server, then try again.");
      else if (e instanceof ApiError && e.status === 404) setError("The server no longer knows this process or host. Refresh the page.");
      else setError(describeError(e));
    } finally {
      setBusy(false);
    }
  };

  const needsTyping = !!spec?.typeToConfirm && typed.trim() !== spec.typeToConfirm;

  return (
    <Dialog
      open={!!spec}
      onClose={close}
      title={queued != null ? "Request queued" : (spec?.title ?? "")}
      footer={
        queued != null ? (
          <Button variant="primary" onClick={close}>
            Done
          </Button>
        ) : (
          <>
            <Button onClick={close} disabled={busy}>
              Cancel
            </Button>
            <Button variant="danger" busy={busy} disabled={needsTyping} onClick={confirm}>
              {busy ? "Sending" : spec?.confirmLabel}
            </Button>
          </>
        )
      }
    >
      {queued != null ? (
        <p>
          The server queued this as action <span class="num mono">{queued}</span>. The agent on <strong>{props.host}</strong> receives it with the
          reply to its next batch of events. Its delivery and result appear in the action history.
        </p>
      ) : (
        <>
          {spec?.body}
          {spec?.typeToConfirm && (
            <label class="field">
              <span class="field-label">
                Type <span class="mono">{spec.typeToConfirm}</span> to confirm
              </span>
              <input
                class="input mono"
                value={typed}
                spellcheck={false}
                autocomplete="off"
                onInput={(e) => setTyped((e.target as HTMLInputElement).value)}
              />
            </label>
          )}
          {error && (
            <p class="form-error" role="alert">
              {error}
            </p>
          )}
        </>
      )}
    </Dialog>
  );
}

/** A succeeded quarantine can be restored unless a later restore of it is waiting or succeeded. */
function restorable(a: ActionRow, rows: ActionRow[]) {
  if (actionBody(a).action !== "quarantine_file" || a.ok !== true) return false;
  return !rows.some((r) => {
    const b = actionBody(r);
    return b.action === "restore_file" && b.quarantine === a.id && r.ok !== false;
  });
}

export function ActionHistory({
  rows,
  now,
  onRestore,
}: {
  rows: ActionRow[];
  now: number;
  onRestore?: (quarantine: ActionRow) => void;
}) {
  return (
    <ol class="actions-list">
      {rows.map((a) => {
        const b = actionBody(a);
        const st = actionState(a);
        const target = actionTarget(b);
        return (
          <li key={a.id} class="action-item">
            <div class="action-head">
              <span class="action-title">{actionTitle(b)}</span>
              <span class={`action-state state-${st}`}>{ACTION_STATE_LABEL[st]}</span>
            </div>
            {target && <div class="action-target mono">{target}</div>}
            <dl class="action-steps num">
              <div>
                <dt>Requested</dt>
                <dd>
                  <Time iso={a.requested} />
                </dd>
              </div>
              <div>
                <dt>Delivered</dt>
                <dd>{a.delivered ? <Time iso={a.delivered} /> : <span class="muted">Not yet</span>}</dd>
              </div>
              <div>
                <dt>Action</dt>
                <dd class="mono">{a.id}</dd>
              </div>
            </dl>
            {a.result && <p class={`action-result${a.ok === false ? " failed" : ""}`}>{a.result}</p>}
            {onRestore && restorable(a, rows) && (
              <Button class="action-restore" onClick={() => onRestore(a)}>
                Restore file
              </Button>
            )}
            {!a.delivered && (
              <p class="muted action-note">
                Queued <Time iso={a.requested} now={now} relative />. The agent picks it up when it next sends events.
              </p>
            )}
          </li>
        );
      })}
    </ol>
  );
}
