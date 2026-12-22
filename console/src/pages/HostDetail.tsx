import { useEffect, useState } from "preact/hooks";
import { type ActionRow, api, ApiError } from "../api";
import { ActionDialog, ActionHistory, type ActionSpec, EventList } from "../components";
import { actionBody, actionState, EVENT_KINDS, kindLabel } from "../format";
import { IconChevronLeft } from "../icons";
import { useNow, useResource } from "../lib";
import { Button, EmptyState, ErrorState, Fact, Link, SeverityPill, SkeletonRows, Time, Updated } from "../ui";

export function HostDetailPage({ host }: { host: string }) {
  const now = useNow();
  const hosts = useResource("hosts", api.hosts, 30000);
  const [kind, setKind] = useState("");
  const [limit, setLimit] = useState(200);
  const events = useResource(`hevents:${host}:${kind}:${limit}`, () => api.hostEvents(host, { kind: kind || undefined, limit }), 30000);
  const alerts = useResource(`alerts?host=${host}`, () => api.alerts({ host, limit: 2000 }), 30000);
  const [pending, setPending] = useState(false);
  const actions = useResource(`actions:${host}`, () => api.actions(host), pending ? 5000 : 30000);
  const [spec, setSpec] = useState<ActionSpec | null>(null);
  const [killKey, setKillKey] = useState("");
  const [qPath, setQPath] = useState("");
  const [inputError, setInputError] = useState<string | null>(null);

  const h = hosts.data?.find((x) => x.name === host);
  const actionsUnsupported = actions.error instanceof ApiError && actions.error.status === 404;
  const actionRows = actions.data ?? [];
  const inFlight = actionRows.filter((a) => {
    const s = actionState(a);
    return s === "waiting" || s === "delivered";
  });
  useEffect(() => {
    setPending(inFlight.length > 0);
    if (inFlight.length === 0 && actions.data) hosts.reload();
  }, [inFlight.length]);
  useEffect(() => {
    if (location.hash === "#response") document.getElementById("response")?.scrollIntoView();
  }, [!!actions.data]);

  const pendingIsolation = inFlight.find((a) => {
    const b = actionBody(a).action;
    return b === "isolate_host" || b === "release_host";
  });
  const openAlerts = (alerts.data ?? []).filter((a) => a.status === "open" || a.status === "investigating");

  const back = (
    <Link href="/hosts" class="back">
      <IconChevronLeft />
      Hosts
    </Link>
  );

  if (hosts.data && !h) {
    return (
      <div class="page">
        {back}
        <EmptyState title={`No host named ${host} has reported to this server.`}>
          <Link href="/hosts">See the hosts that have reported</Link>
        </EmptyState>
      </div>
    );
  }
  if (hosts.error && !hosts.data) {
    return (
      <div class="page">
        {back}
        <ErrorState error={hosts.error} onRetry={hosts.reload} />
      </div>
    );
  }

  const onQueued = () => {
    setKillKey("");
    setQPath("");
    actions.reload();
    setPending(true);
  };

  const isolateSpec: ActionSpec = {
    request: { action: "isolate_host" },
    title: `Isolate ${host}?`,
    confirmLabel: "Isolate host",
    typeToConfirm: host,
    body: (
      <p>
        The agent on <strong>{host}</strong> will isolate the host from the network. This page shows the host as isolated only after the agent
        confirms it.
      </p>
    ),
  };
  const releaseSpec: ActionSpec = {
    request: { action: "release_host" },
    title: `Release ${host} from isolation?`,
    confirmLabel: "Release host",
    body: (
      <p>
        The agent on <strong>{host}</strong> will restore normal network access. Only release a host once the investigation no longer needs it
        contained.
      </p>
    ),
  };

  const askKill = (e: Event) => {
    e.preventDefault();
    const k = killKey.trim();
    if (!/^\d+\.\d+$/.test(k)) {
      setInputError("Enter a process key as pid.version, for example 603.2. Keys are shown in the process tree and events.");
      return;
    }
    setInputError(null);
    setSpec({
      request: { action: "kill_process", key: k },
      title: `Kill process ${k} on ${host}?`,
      confirmLabel: "Kill process",
      body: (
        <p>
          The agent on <strong>{host}</strong> will stop the process with key <span class="mono">{k}</span> (pid {k.split(".")[0]}). The server
          checks that it is still the running image before queueing the request.
        </p>
      ),
    });
  };

  const askQuarantine = (e: Event) => {
    e.preventDefault();
    const p = qPath.trim();
    if (!p.startsWith("/")) {
      setInputError("Enter an absolute file path, starting with a slash.");
      return;
    }
    setInputError(null);
    setSpec({
      request: { action: "quarantine_file", path: p },
      title: `Quarantine a file on ${host}?`,
      confirmLabel: "Quarantine file",
      body: (
        <>
          <p>
            The agent on <strong>{host}</strong> will quarantine this file:
          </p>
          <p class="mono path-block">{p}</p>
        </>
      ),
    });
  };

  const askRestore = (q: ActionRow) => {
    const path = String(actionBody(q).path ?? "");
    setSpec({
      request: { action: "restore_file", quarantine: q.id },
      title: `Restore a file on ${host}?`,
      confirmLabel: "Restore file",
      body: (
        <>
          <p>
            The agent on <strong>{host}</strong> will put this file back where it was quarantined from, with its original owner and
            permissions:
          </p>
          <p class="mono path-block">{path}</p>
          <p>Only restore a file you have checked and know is safe. The agent refuses if something else now exists at that path.</p>
        </>
      ),
    });
  };

  return (
    <div class="page">
      {back}
      <header class="host-head">
        <h1 class="mono">{host}</h1>
        {h ? (
          <dl class="facts inline">
            <Fact label="Network">
              {h.isolated === undefined ? "Unknown" : h.isolated ? <strong class="isolated">Isolated</strong> : "Connected"}
              {pendingIsolation && <span class="muted">, {actionBody(pendingIsolation).action === "isolate_host" ? "isolation" : "release"} pending</span>}
            </Fact>
            <Fact label="Last seen">
              <Time iso={h.last_seen} now={now} relative />
            </Fact>
            <Fact label="First seen">
              <Time iso={h.first_seen} />
            </Fact>
            <Fact label="Agent">
              {h.os} <span class="mono">{h.agent_version}</span>
            </Fact>
            <Fact label="Events stored">
              <span class="num">{h.events.toLocaleString()}</span>
            </Fact>
          </dl>
        ) : (
          <SkeletonRows rows={1} />
        )}
      </header>

      <div class="detail-grid side-first">
        <div class="detail-main">
          <section class="section">
            <div class="section-head">
              <h2>Unresolved alerts</h2>
              <Link href={`/alerts?host=${encodeURIComponent(host)}&status=all`}>All alerts for this host</Link>
            </div>
            {alerts.error && !alerts.data ? (
              <ErrorState error={alerts.error} onRetry={alerts.reload} />
            ) : !alerts.data ? (
              <SkeletonRows rows={2} />
            ) : openAlerts.length === 0 ? (
              <p class="muted">No open or investigating alerts on this host.</p>
            ) : (
              <ul class="mini-alerts">
                {openAlerts.slice(0, 6).map((a) => (
                  <li key={a.id}>
                    <SeverityPill severity={a.severity} />
                    <Link href={`/alerts/${a.id}`} class="mini-title">
                      {a.title}
                    </Link>
                    <span class="muted num mini-time">
                      <Time iso={a.time} now={now} relative />
                    </span>
                  </li>
                ))}
                {openAlerts.length > 6 && (
                  <li class="muted">
                    <Link href={`/alerts?host=${encodeURIComponent(host)}`}>{openAlerts.length - 6} more unresolved alerts</Link>
                  </li>
                )}
              </ul>
            )}
          </section>

          <section class="section">
            <div class="section-head">
              <h2>Recent events</h2>
              <div class="section-tools">
                <select class="select" aria-label="Event kind" value={kind} onChange={(e) => setKind((e.target as HTMLSelectElement).value)}>
                  <option value="">All kinds</option>
                  {EVENT_KINDS.map((k) => (
                    <option value={k} key={k}>
                      {kindLabel(k)}
                    </option>
                  ))}
                </select>
                <Updated at={events.updatedAt} loading={events.loading} onRefresh={events.reload} />
              </div>
            </div>
            {events.error && !events.data ? (
              <ErrorState error={events.error} onRetry={events.reload} />
            ) : !events.data ? (
              <SkeletonRows rows={8} />
            ) : events.data.length === 0 ? (
              <EmptyState title={kind ? `No ${kindLabel(kind).toLowerCase()} events stored for this host.` : "No events stored for this host."}>
                {kind && <Button onClick={() => setKind("")}>Show all kinds</Button>}
              </EmptyState>
            ) : (
              <>
                <p class="muted num list-caption">Newest first, {events.data.length} events. Select a row for the raw JSON.</p>
                <div class="panel flush">
                  <EventList events={events.data} showDate />
                </div>
                {events.data.length >= limit && limit < 5000 && (
                  <div class="more">
                    <Button busy={events.loading} onClick={() => setLimit((l) => Math.min(l * 5, 5000))}>
                      Load older events
                    </Button>
                  </div>
                )}
              </>
            )}
          </section>
        </div>

        <aside class="detail-side" id="response">
          <section class="section">
            <h2>Response</h2>
            {actionsUnsupported ? (
              <p class="muted">
                This server does not support response actions yet: it returned 404 for the actions endpoint. Update the Nightjar server to queue
                kill, quarantine and isolation requests.
              </p>
            ) : (
              <>
                <p class="muted">Every action asks for confirmation. The agent receives it with the reply to its next batch of events.</p>
                <div class="stack">
                  {h?.isolated ? (
                    <Button variant="secondary" disabled={!!pendingIsolation} onClick={() => setSpec(releaseSpec)}>
                      Release from isolation
                    </Button>
                  ) : (
                    <Button variant="danger" disabled={!!pendingIsolation || !h} onClick={() => setSpec(isolateSpec)}>
                      Isolate host
                    </Button>
                  )}
                  {pendingIsolation && <p class="muted">An isolation change is already waiting for the agent.</p>}
                </div>
                <form class="inline-form" onSubmit={askKill}>
                  <label class="field">
                    <span class="field-label">Kill process by key</span>
                    <input
                      class="input mono"
                      placeholder="603.2"
                      value={killKey}
                      inputMode="decimal"
                      onInput={(e) => setKillKey((e.target as HTMLInputElement).value)}
                    />
                  </label>
                  <Button type="submit" variant="secondary">
                    Kill
                  </Button>
                </form>
                <form class="inline-form" onSubmit={askQuarantine}>
                  <label class="field">
                    <span class="field-label">Quarantine file</span>
                    <input
                      class="input mono"
                      placeholder="/tmp/payload"
                      value={qPath}
                      spellcheck={false}
                      onInput={(e) => setQPath((e.target as HTMLInputElement).value)}
                    />
                  </label>
                  <Button type="submit" variant="secondary">
                    Quarantine
                  </Button>
                </form>
                {inputError && (
                  <p class="form-error" role="alert">
                    {inputError}
                  </p>
                )}
              </>
            )}
          </section>

          {!actionsUnsupported && (
            <section class="section">
              <div class="section-head">
                <h2>Action history</h2>
                {actions.data && <Updated at={actions.updatedAt} loading={actions.loading} onRefresh={actions.reload} />}
              </div>
              {actions.error && !actions.data ? (
                <ErrorState error={actions.error} onRetry={actions.reload} />
              ) : !actions.data ? (
                <SkeletonRows rows={3} />
              ) : actionRows.length === 0 ? (
                <p class="muted">No response actions have been requested for this host.</p>
              ) : (
                <ActionHistory rows={actionRows} now={now} onRestore={askRestore} />
              )}
            </section>
          )}
        </aside>
      </div>

      <ActionDialog host={host} spec={spec} onClose={() => setSpec(null)} onQueued={onQueued} />
    </div>
  );
}
