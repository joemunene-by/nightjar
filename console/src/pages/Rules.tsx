import { useMemo, useState } from "preact/hooks";
import type { Severity } from "../api";
import { api } from "../api";
import { SEVERITY_ORDER, tacticLabel } from "../format";
import { setQuery, useResource, useRoute } from "../lib";
import { Button, EmptyState, ErrorState, Link, PageHead, SeverityPill, SkeletonRows, Updated } from "../ui";

const LOGIC: Record<string, string> = { single: "Single event", sequence: "Sequence", threshold: "Threshold" };

export function RulesPage() {
  const { query } = useRoute();
  const rules = useResource("rules", api.rules);
  const alerts = useResource("alerts?host=", () => api.alerts({ limit: 2000 }));
  const tactic = query.get("tactic") ?? "";
  const [search, setSearch] = useState("");
  const [open, setOpen] = useState<string | null>(null);

  const fired = useMemo(() => {
    const m = new Map<string, number>();
    for (const a of alerts.data ?? []) m.set(a.rule, (m.get(a.rule) ?? 0) + 1);
    return m;
  }, [alerts.data]);

  const tactics = useMemo(() => [...new Set((rules.data ?? []).map((r) => r.tactic))].sort(), [rules.data]);
  const list = useMemo(() => {
    const q = search.trim().toLowerCase();
    return (rules.data ?? [])
      .filter(
        (r) =>
          (!tactic || r.tactic === tactic) &&
          (!q || `${r.id} ${r.title} ${r.description} ${r.techniques.join(" ")}`.toLowerCase().includes(q)),
      )
      .sort((a, b) => SEVERITY_ORDER[a.severity as Severity] - SEVERITY_ORDER[b.severity as Severity] || a.title.localeCompare(b.title));
  }, [rules.data, tactic, search]);

  return (
    <div class="page">
      <PageHead
        title="Detection rules"
        sub={rules.data ? `${rules.data.length} rules loaded on the server, ${fired.size} of them have fired.` : undefined}
        actions={<Updated at={rules.updatedAt} loading={rules.loading} onRefresh={rules.reload} />}
      />
      <div class="toolbar">
        <div class="toolbar-filters">
          <select class="select" aria-label="Tactic" value={tactic} onChange={(e) => setQuery({ tactic: (e.target as HTMLSelectElement).value || undefined })}>
            <option value="">All tactics</option>
            {tactics.map((t) => (
              <option value={t} key={t}>
                {tacticLabel(t)}
              </option>
            ))}
          </select>
          <input
            class="input search"
            type="search"
            placeholder="Search rules or technique IDs"
            aria-label="Search rules"
            value={search}
            onInput={(e) => setSearch((e.target as HTMLInputElement).value)}
          />
        </div>
      </div>
      {rules.error && !rules.data ? (
        <ErrorState error={rules.error} onRetry={rules.reload} />
      ) : !rules.data ? (
        <SkeletonRows rows={8} />
      ) : rules.data.length === 0 ? (
        <EmptyState title="The server has no rules loaded.">
          <p>
            Start the server with <span class="mono">--rules</span> pointing at a folder of rule files, such as the repository's rules folder.
          </p>
        </EmptyState>
      ) : list.length === 0 ? (
        <EmptyState title="No rules match this search.">
          <Button
            onClick={() => {
              setSearch("");
              setQuery({ tactic: undefined });
            }}
          >
            Clear filters
          </Button>
        </EmptyState>
      ) : (
        <ul class="rules">
          {list.map((r) => {
            const isOpen = open === r.id;
            const n = fired.get(r.id) ?? 0;
            return (
              <li key={r.id} class={isOpen ? "open" : undefined}>
                <button type="button" class="rule-row" aria-expanded={isOpen} onClick={() => setOpen(isOpen ? null : r.id)}>
                  <SeverityPill severity={r.severity} />
                  <span class="rule-main">
                    <span class="rule-name">{r.title}</span>
                    <span class="rule-sub mono">{r.id}</span>
                  </span>
                  <span class="rule-tactic">{tacticLabel(r.tactic)}</span>
                  <span class="rule-tech mono">{r.techniques.join(", ")}</span>
                  <span class={`rule-fired num${n ? "" : " muted"}`}>{n ? `${n} ${n === 1 ? "alert" : "alerts"}` : "No alerts"}</span>
                </button>
                {isOpen && (
                  <div class="rule-body">
                    <p>{r.description}</p>
                    <dl class="facts inline">
                      <div class="fact">
                        <dt>Logic</dt>
                        <dd>{LOGIC[r.kind] ?? r.kind}</dd>
                      </div>
                      <div class="fact">
                        <dt>ATT&CK</dt>
                        <dd class="tech-list">
                          {r.techniques.map((t) => (
                            <a key={t} class="mono" href={`https://attack.mitre.org/techniques/${t.replace(".", "/")}/`} target="_blank" rel="noreferrer noopener">
                              {t}
                            </a>
                          ))}
                        </dd>
                      </div>
                    </dl>
                    {r.false_positives.length > 0 && (
                      <>
                        <h3>Known false positives</h3>
                        <ul class="plain-list">
                          {r.false_positives.map((f, i) => (
                            <li key={i}>{f}</li>
                          ))}
                        </ul>
                      </>
                    )}
                    {n > 0 && (
                      <p>
                        <Link href={`/alerts?status=all&q=${encodeURIComponent(r.id)}`}>See the {n === 1 ? "alert" : `${n} alerts`} from this rule</Link>
                      </p>
                    )}
                  </div>
                )}
              </li>
            );
          })}
        </ul>
      )}
    </div>
  );
}
