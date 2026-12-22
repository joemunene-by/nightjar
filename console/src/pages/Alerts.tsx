import { useMemo, useState } from "preact/hooks";
import type { Alert, AlertStatus, Severity } from "../api";
import { api, describeError } from "../api";
import { SEVERITY_ORDER, STATUS_LABEL } from "../format";
import { navigate, setQuery, useNow, useResource, useRoute } from "../lib";
import { Button, EmptyState, ErrorState, Link, PageHead, SeverityPill, SkeletonRows, Time, Updated } from "../ui";

const STATUSES: AlertStatus[] = ["open", "investigating", "resolved", "false_positive"];
const SEVERITIES: Severity[] = ["critical", "high", "medium", "low"];

export function AlertsPage() {
  const { query } = useRoute();
  const status = query.get("status") ?? "open";
  const host = query.get("host") ?? "";
  const severity = (query.get("severity") ?? "") as Severity | "";
  const sort = query.get("sort") === "severity" ? "severity" : "time";
  const [search, setSearch] = useState(query.get("q") ?? "");
  const now = useNow();

  const alerts = useResource(`alerts?host=${host}`, () => api.alerts({ host: host || undefined, limit: 2000 }), 30000);
  const hosts = useResource("hosts", api.hosts);
  const [selected, setSelected] = useState<Set<number>>(new Set());
  const [busy, setBusy] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);

  const all = alerts.data ?? [];
  const counts = useMemo(() => {
    const c: Record<string, number> = { all: all.length };
    for (const a of all) c[a.status] = (c[a.status] ?? 0) + 1;
    return c;
  }, [all]);
  const unresolvedBySeverity = useMemo(() => {
    const c: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0 };
    for (const a of all) if (a.status === "open" || a.status === "investigating") c[a.severity] = (c[a.severity] ?? 0) + 1;
    return c;
  }, [all]);

  const rows = useMemo(() => {
    const q = search.trim().toLowerCase();
    const r = all.filter(
      (a) =>
        (status === "all" || a.status === status) &&
        (!severity || a.severity === severity) &&
        (!q || `${a.title} ${a.summary} ${a.rule} ${a.host} ${a.process}`.toLowerCase().includes(q)),
    );
    if (sort === "severity")
      r.sort((a, b) => SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity] || b.time.localeCompare(a.time) || b.id - a.id);
    return r;
  }, [all, status, severity, search, sort]);

  const visibleSelected = rows.filter((a) => selected.has(a.id));
  const allVisibleSelected = rows.length > 0 && visibleSelected.length === rows.length;

  const setStatus = async (ids: number[], next: AlertStatus) => {
    setBusy(true);
    setActionError(null);
    const done: number[] = [];
    try {
      for (const id of ids) {
        await api.setAlertStatus(id, next);
        done.push(id);
      }
    } catch (e) {
      setActionError(`${done.length ? `${done.length} of ${ids.length} alerts were updated. ` : ""}${describeError(e)}`);
    } finally {
      const doneSet = new Set(done);
      alerts.mutate((list) => list.map((a) => (doneSet.has(a.id) ? { ...a, status: next } : a)));
      setSelected((s) => new Set([...s].filter((id) => !doneSet.has(id))));
      setBusy(false);
      if (done.length) {
        hosts.reload();
      }
    }
  };

  const filtersActive = !!(severity || search || host || status !== "open");
  const toggle = (id: number) =>
    setSelected((s) => {
      const n = new Set(s);
      if (n.has(id)) n.delete(id);
      else n.add(id);
      return n;
    });

  return (
    <div class="page">
      <PageHead
        title="Alerts"
        sub={
          alerts.data
            ? `${unresolvedBySeverity.critical + unresolvedBySeverity.high + unresolvedBySeverity.medium + unresolvedBySeverity.low} unresolved across ${new Set(all.filter((a) => a.status === "open" || a.status === "investigating").map((a) => a.host)).size} hosts`
            : undefined
        }
        actions={<Updated at={alerts.updatedAt} loading={alerts.loading} onRefresh={alerts.reload} />}
      />

      {alerts.data && (
        <div class="sev-strip" role="group" aria-label="Unresolved alerts by severity">
          {SEVERITIES.map((s) => (
            <button
              type="button"
              key={s}
              class={`sev-stat${severity === s ? " active" : ""}`}
              aria-pressed={severity === s}
              onClick={() => setQuery({ severity: severity === s ? undefined : s })}
            >
              <span class={`sev-stat-n num sev-text-${s}${unresolvedBySeverity[s] === 0 ? " zero" : ""}`}>{unresolvedBySeverity[s]}</span>
              <span class="sev-stat-label">{s[0].toUpperCase() + s.slice(1)}</span>
            </button>
          ))}
        </div>
      )}

      <div class="toolbar">
        <div class="segmented" role="tablist" aria-label="Status">
          {[...STATUSES, "all"].map((s) => (
            <button
              type="button"
              role="tab"
              key={s}
              aria-selected={status === s}
              class={status === s ? "active" : ""}
              onClick={() => {
                setSelected(new Set());
                setQuery({ status: s === "open" ? undefined : s });
              }}
            >
              {s === "all" ? "All" : STATUS_LABEL[s]}
              {alerts.data && <span class="seg-count num">{counts[s] ?? 0}</span>}
            </button>
          ))}
        </div>
        <div class="toolbar-filters">
          <select
            class="select"
            aria-label="Host"
            value={host}
            onChange={(e) => {
              setSelected(new Set());
              setQuery({ host: (e.target as HTMLSelectElement).value || undefined });
            }}
          >
            <option value="">All hosts</option>
            {hosts.data?.map((h) => (
              <option value={h.name} key={h.name}>
                {h.name}
              </option>
            ))}
            {host && !hosts.data?.some((h) => h.name === host) && <option value={host}>{host}</option>}
          </select>
          <select
            class="select"
            aria-label="Severity"
            value={severity}
            onChange={(e) => setQuery({ severity: (e.target as HTMLSelectElement).value || undefined })}
          >
            <option value="">Any severity</option>
            {SEVERITIES.map((s) => (
              <option value={s} key={s}>
                {s[0].toUpperCase() + s.slice(1)}
              </option>
            ))}
          </select>
          <input
            class="input search"
            type="search"
            placeholder="Search title, rule, process"
            aria-label="Search alerts"
            value={search}
            onInput={(e) => setSearch((e.target as HTMLInputElement).value)}
          />
        </div>
      </div>

      {selected.size > 0 && (
        <div class="bulk-bar" role="region" aria-label="Bulk triage">
          <span class="num">{selected.size} selected</span>
          <div class="bulk-actions">
            {status !== "investigating" && (
              <Button busy={busy} onClick={() => setStatus([...selected], "investigating")}>
                Investigate
              </Button>
            )}
            {status !== "resolved" && (
              <Button busy={busy} onClick={() => setStatus([...selected], "resolved")}>
                Resolve
              </Button>
            )}
            {status !== "false_positive" && (
              <Button busy={busy} onClick={() => setStatus([...selected], "false_positive")}>
                False positive
              </Button>
            )}
            {status !== "open" && (
              <Button busy={busy} onClick={() => setStatus([...selected], "open")}>
                Reopen
              </Button>
            )}
            <Button disabled={busy} onClick={() => setSelected(new Set())}>
              Clear
            </Button>
          </div>
        </div>
      )}
      {actionError && (
        <p class="form-error" role="alert">
          {actionError}
        </p>
      )}

      {alerts.error && !alerts.data ? (
        <ErrorState error={alerts.error} onRetry={alerts.reload} />
      ) : !alerts.data ? (
        <SkeletonRows rows={8} />
      ) : all.length === 0 ? (
        <EmptyState title={host ? `No alerts for ${host} yet.` : "No alerts yet."}>
          <p>
            Alerts appear here when an agent's events match a detection rule. Check that agents are reporting on the{" "}
            <Link href="/hosts">Hosts</Link> page, and see what is being watched for on the <Link href="/rules">Rules</Link> page.
          </p>
        </EmptyState>
      ) : rows.length === 0 ? (
        <EmptyState title="No alerts match these filters.">
          {filtersActive && (
            <Button
              onClick={() => {
                setSearch("");
                setQuery({ status: undefined, severity: undefined, host: undefined });
              }}
            >
              Clear filters
            </Button>
          )}
        </EmptyState>
      ) : (
        <>
          {alerts.error ? <p class="form-error">{describeError(alerts.error)} Showing the last loaded list.</p> : null}
          <table class="table alerts-table">
            <thead>
              <tr>
                <th class="col-check">
                  <input
                    type="checkbox"
                    class="check"
                    aria-label="Select all shown alerts"
                    checked={allVisibleSelected}
                    onChange={() => setSelected(allVisibleSelected ? new Set() : new Set(rows.map((a) => a.id)))}
                  />
                </th>
                <th class="col-sev">
                  <button type="button" class={`th-sort${sort === "severity" ? " active" : ""}`} onClick={() => setQuery({ sort: "severity" })}>
                    Severity
                  </button>
                </th>
                <th>Alert</th>
                <th class="col-host">Host</th>
                <th class="col-proc">Process</th>
                <th class="col-time">
                  <button type="button" class={`th-sort${sort === "time" ? " active" : ""}`} onClick={() => setQuery({ sort: undefined })}>
                    Time
                  </button>
                </th>
                <th class="col-status">Status</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((a) => (
                <AlertRowView
                  key={a.id}
                  a={a}
                  now={now}
                  checked={selected.has(a.id)}
                  busy={busy}
                  onToggle={() => toggle(a.id)}
                  onStatus={(s) => setStatus([a.id], s)}
                />
              ))}
            </tbody>
          </table>
          <p class="table-foot muted num">
            Showing {rows.length} of {all.length} alerts
          </p>
        </>
      )}
    </div>
  );
}

function AlertRowView(props: {
  a: Alert;
  now: number;
  checked: boolean;
  busy: boolean;
  onToggle: () => void;
  onStatus: (s: AlertStatus) => void;
}) {
  const { a } = props;
  const href = `/alerts/${a.id}`;
  const stop = (e: Event) => e.stopPropagation();
  return (
    <tr
      class={`row-link${props.checked ? " selected" : ""}${a.status === "resolved" || a.status === "false_positive" ? " row-done" : ""}`}
      onClick={(e) => {
        if ((e.target as HTMLElement).closest("a,button,input,select,label")) return;
        if (window.getSelection()?.toString()) return;
        navigate(href);
      }}
    >
      <td class="col-check" onClick={stop}>
        <input type="checkbox" class="check" aria-label={`Select alert ${a.id}`} checked={props.checked} onChange={props.onToggle} />
      </td>
      <td class="col-sev">
        <SeverityPill severity={a.severity} />
      </td>
      <td class="col-alert">
        <Link href={href} class="row-title">
          {a.title}
        </Link>
        <span class="row-sub">{a.summary}</span>
        <span class="row-meta-phone muted">
          <span>{a.host}</span>
          <Time iso={a.time} now={props.now} relative />
        </span>
      </td>
      <td class="col-host">
        <Link href={`/hosts/${encodeURIComponent(a.host)}`}>{a.host}</Link>
      </td>
      <td class="col-proc mono num">{a.process ? `pid ${a.process.split(".")[0]}` : "agent"}</td>
      <td class="col-time">
        <Time iso={a.time} />
        <span class="cell-sub">
          <Time iso={a.time} now={props.now} relative />
        </span>
      </td>
      <td class="col-status" onClick={stop}>
        <select
          class={`select select-inline status-${a.status}`}
          aria-label={`Status of alert ${a.id}`}
          value={a.status}
          disabled={props.busy}
          onChange={(e) => props.onStatus((e.target as HTMLSelectElement).value as AlertStatus)}
        >
          {STATUSES.map((s) => (
            <option value={s} key={s}>
              {STATUS_LABEL[s]}
            </option>
          ))}
        </select>
      </td>
    </tr>
  );
}
