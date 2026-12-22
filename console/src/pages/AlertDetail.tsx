import { useState } from "preact/hooks";
import type { AlertStatus, ProcRow } from "../api";
import { api, ApiError, describeError } from "../api";
import { ActionDialog, type ActionSpec, EventList, ProcessTree } from "../components";
import { basename, cmdline, plural, signer, STATUS_LABEL, tacticLabel, userName } from "../format";
import { IconChevronLeft } from "../icons";
import { useResource } from "../lib";
import { Button, EmptyState, ErrorState, Fact, Link, SeverityWord, SkeletonRows, Time } from "../ui";

const STATUSES: AlertStatus[] = ["open", "investigating", "resolved", "false_positive"];

export function AlertDetailPage({ id }: { id: string }) {
  const detail = useResource(`alert:${id}`, () => api.alert(id));
  const rules = useResource("rules", api.rules);
  const [selectedKey, setSelectedKey] = useState<string | null>(null);
  const [statusBusy, setStatusBusy] = useState(false);
  const [statusError, setStatusError] = useState<string | null>(null);
  const [spec, setSpec] = useState<ActionSpec | null>(null);

  const back = (
    <Link href="/alerts" class="back">
      <IconChevronLeft />
      Alerts
    </Link>
  );

  if (detail.error && !detail.data) {
    const notFound = detail.error instanceof ApiError && detail.error.status === 404;
    return (
      <div class="page">
        {back}
        {notFound ? (
          <EmptyState title={`Alert ${id} does not exist on this server.`}>
            <Link href="/alerts">Return to the alert queue</Link>
          </EmptyState>
        ) : (
          <ErrorState error={detail.error} onRetry={detail.reload} />
        )}
      </div>
    );
  }
  if (!detail.data) {
    return (
      <div class="page">
        {back}
        <SkeletonRows rows={10} />
      </div>
    );
  }

  const { alert, events, tree } = detail.data;
  const rule = rules.data?.find((r) => r.id === alert.rule);
  const root = tree?.root;
  const selKey = selectedKey ?? root?.key ?? alert.process;
  const selected: ProcRow | undefined = tree ? findProc(tree, selKey) : undefined;

  const setStatus = async (s: AlertStatus) => {
    setStatusBusy(true);
    setStatusError(null);
    try {
      await api.setAlertStatus(alert.id, s);
      detail.mutate((d) => ({ ...d, alert: { ...d.alert, status: s } }));
    } catch (e) {
      setStatusError(describeError(e));
    } finally {
      setStatusBusy(false);
    }
  };

  const killSpec = (p: ProcRow): ActionSpec => ({
    request: { action: "kill_process", key: p.key },
    title: `Kill ${basename(p.path)} on ${alert.host}?`,
    confirmLabel: "Kill process",
    body: (
      <>
        <p>
          The agent on <strong>{alert.host}</strong> will stop this process. The server checks that it is still the running image before queueing the request.
        </p>
        <dl class="facts compact">
          <Fact label="Process" mono>
            {p.path}
          </Fact>
          <Fact label="PID and key" mono>
            {p.pid} ({p.key})
          </Fact>
          <Fact label="Command line" mono>
            {cmdline(p.args, p.path)}
          </Fact>
        </dl>
      </>
    ),
  });

  const isolateSpec: ActionSpec = {
    request: { action: "isolate_host" },
    title: `Isolate ${alert.host}?`,
    confirmLabel: "Isolate host",
    typeToConfirm: alert.host,
    body: (
      <p>
        The agent on <strong>{alert.host}</strong> will isolate the host from the network. The console marks the host as isolated only after the
        agent confirms it. Release it from the host page when the investigation is done.
      </p>
    ),
  };

  return (
    <div class="page">
      {back}
      <header class="alert-head">
        <div class="alert-head-meta">
          <SeverityWord severity={alert.severity} />
          <span class="muted mono">{alert.rule}</span>
          <span class="muted num">Alert {alert.id}</span>
        </div>
        <h1>{alert.title}</h1>
        <p class="alert-summary mono">{alert.summary}</p>
        <dl class="facts inline">
          <Fact label="Host">
            <Link href={`/hosts/${encodeURIComponent(alert.host)}`}>{alert.host}</Link>
          </Fact>
          <Fact label="Raised">
            <Time iso={alert.time} />
          </Fact>
          <Fact label="Tactic">{tacticLabel(alert.tactic)}</Fact>
        </dl>
        <div class="triage">
          <span class="field-label" id="triage-label">
            Triage status
          </span>
          <div class="segmented" role="radiogroup" aria-labelledby="triage-label">
            {STATUSES.map((s) => (
              <button
                type="button"
                role="radio"
                key={s}
                aria-checked={alert.status === s}
                class={alert.status === s ? "active" : ""}
                disabled={statusBusy}
                onClick={() => alert.status !== s && setStatus(s)}
              >
                {STATUS_LABEL[s]}
              </button>
            ))}
          </div>
          {statusError && (
            <p class="form-error" role="alert">
              {statusError}
            </p>
          )}
        </div>
      </header>

      <div class="detail-grid">
        <div class="detail-main">
          <section class="section">
            <div class="section-head">
              <h2>Process tree</h2>
              <span class="muted">Ancestors above, the alerting process highlighted, its children below. Select a process to see its events.</span>
            </div>
            {!alert.process ? (
              <EmptyState title="This alert is about the agent, not a process.">
                <p>
                  The server raised it because <span class="mono">{alert.host}</span> stopped checking in. Look at the host's last
                  events, then check whether the machine is on and the agent is running.
                </p>
              </EmptyState>
            ) : tree ? (
              <div class="panel tree-panel">
                <ProcessTree tree={tree} selected={selKey} onSelect={(p) => setSelectedKey(p.key)} />
              </div>
            ) : (
              <EmptyState title="The server has no process record for this alert.">
                <p>
                  The alert names process <span class="mono">{alert.process}</span>, but no exec or fork event for it reached the server.
                </p>
              </EmptyState>
            )}
          </section>

          {selected && (
            <SelectedProcess host={alert.host} p={selected} onKill={(p) => setSpec(killSpec(p))} />
          )}

          <section class="section">
            <div class="section-head">
              <h2>Matched events</h2>
              <span class="muted num">{plural(events.length, "event")}. Select a row for the raw JSON.</span>
            </div>
            {events.length ? (
              <div class="panel flush">
                <EventList events={events} showDate />
              </div>
            ) : (
              <EmptyState title="The events behind this alert are no longer stored." />
            )}
          </section>
        </div>

        <aside class="detail-side">
          <section class="section">
            <h2>Rule</h2>
            {rules.error && !rules.data ? (
              <ErrorState error={rules.error} onRetry={rules.reload} />
            ) : !rules.data ? (
              <SkeletonRows rows={3} />
            ) : !rule ? (
              <p class="muted">
                Rule <span class="mono">{alert.rule}</span> is no longer loaded on the server, so its description is not available.
              </p>
            ) : (
              <div class="rule-info">
                <p class="rule-title">{rule.title}</p>
                <p>{rule.description}</p>
                <dl class="facts">
                  <Fact label="ATT&CK techniques">
                    <span class="tech-list">
                      {rule.techniques.map((t) => (
                        <a
                          key={t}
                          class="mono"
                          href={`https://attack.mitre.org/techniques/${t.replace(".", "/")}/`}
                          target="_blank"
                          rel="noreferrer noopener"
                        >
                          {t}
                        </a>
                      ))}
                    </span>
                  </Fact>
                  <Fact label="Tactic">{tacticLabel(rule.tactic)}</Fact>
                  <Fact label="Logic">{rule.kind === "single" ? "Single event" : rule.kind === "sequence" ? "Sequence of events" : "Threshold"}</Fact>
                </dl>
                {rule.false_positives.length > 0 && (
                  <>
                    <h3>Known false positives</h3>
                    <ul class="plain-list">
                      {rule.false_positives.map((f, i) => (
                        <li key={i}>{f}</li>
                      ))}
                    </ul>
                  </>
                )}
              </div>
            )}
          </section>

          <section class="section">
            <h2>Response</h2>
            <p class="muted">Each action asks for confirmation, then waits for the agent to pick it up.</p>
            <div class="stack">
              {root && (
                <Button
                  variant="secondary"
                  disabled={!!root.exited}
                  title={root.exited ? "This process has already exited" : undefined}
                  onClick={() => setSpec(killSpec(root))}
                >
                  {root.exited ? `${basename(root.path)} has exited` : `Kill ${basename(root.path)} (pid ${root.pid})`}
                </Button>
              )}
              <Button variant="secondary" onClick={() => setSpec(isolateSpec)}>
                Isolate {alert.host}
              </Button>
              <Link href={`/hosts/${encodeURIComponent(alert.host)}#response`}>Action history for {alert.host}</Link>
            </div>
          </section>
        </aside>
      </div>

      <ActionDialog host={alert.host} spec={spec} onClose={() => setSpec(null)} onQueued={() => undefined} />
    </div>
  );
}

function findProc(tree: NonNullable<import("../api").AlertDetail["tree"]>, key: string): ProcRow | undefined {
  const a = tree.ancestors.find((p) => p.key === key);
  if (a) return a;
  const walk = (n: import("../api").TreeNode): ProcRow | undefined => {
    if (n.key === key) return n;
    for (const c of n.children) {
      const f = walk(c);
      if (f) return f;
    }
    return undefined;
  };
  return walk(tree.root);
}

function SelectedProcess({ host, p, onKill }: { host: string; p: ProcRow; onKill: (p: ProcRow) => void }) {
  const events = useResource(`pevents:${host}:${p.key}`, () => api.processEvents(host, p.key));
  const killable = !p.exited && !p.replaced_by;
  return (
    <section class="section">
      <div class="section-head">
        <h2>
          {basename(p.path)} <span class="muted mono num">pid {p.pid}</span>
        </h2>
        <Button variant="secondary" disabled={!killable} onClick={() => onKill(p)} title={killable ? undefined : "Only a running, current image can be killed"}>
          Kill process
        </Button>
      </div>
      <dl class="facts grid">
        <Fact label="Path" mono wide>
          {p.path}
        </Fact>
        <Fact label="Command line" mono wide>
          {cmdline(p.args, p.path)}
        </Fact>
        <Fact label="Key" mono>
          {p.key}
        </Fact>
        <Fact label="Parent pid" mono>
          {p.ppid}
        </Fact>
        <Fact label="User">
          {userName(p.uid)}
          {p.euid !== p.uid ? `, effective ${userName(p.euid)}` : ""}
        </Fact>
        <Fact label="Working directory" mono>
          {p.cwd ?? "Not recorded"}
        </Fact>
        <Fact label="Signature">{signer(p)}</Fact>
        <Fact label="Started">
          <Time iso={p.started} />
        </Fact>
        <Fact label="Exited">
          {p.exited ? (
            <>
              <Time iso={p.exited} />
              {p.status != null ? `, status ${p.status}` : ""}
            </>
          ) : (
            "Still running when last reported"
          )}
        </Fact>
      </dl>
      {events.error && !events.data ? (
        <ErrorState error={events.error} onRetry={events.reload} />
      ) : !events.data ? (
        <SkeletonRows rows={3} />
      ) : events.data.length === 0 ? (
        <p class="muted">No events recorded for this process.</p>
      ) : (
        <div class="panel flush">
          <EventList events={events.data} />
        </div>
      )}
    </section>
  );
}
