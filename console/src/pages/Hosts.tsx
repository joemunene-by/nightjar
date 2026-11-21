import { api } from "../api";
import { navigate, useNow, useResource } from "../lib";
import { EmptyState, ErrorState, Link, PageHead, SkeletonRows, Time, Updated } from "../ui";

const STALE_MS = 10 * 60 * 1000;

export function HostsPage() {
  const hosts = useResource("hosts", api.hosts, 30000);
  const now = useNow();
  const list = hosts.data ?? [];
  const isolated = list.filter((h) => h.isolated).length;
  const quiet = list.filter((h) => now - new Date(h.last_seen).getTime() > STALE_MS).length;

  return (
    <div class="page">
      <PageHead
        title="Hosts"
        sub={
          hosts.data
            ? `${list.length} ${list.length === 1 ? "host" : "hosts"} reporting. ${isolated} isolated, ${quiet} silent for over 10 minutes.`
            : undefined
        }
        actions={<Updated at={hosts.updatedAt} loading={hosts.loading} onRefresh={hosts.reload} />}
      />
      {hosts.error && !hosts.data ? (
        <ErrorState error={hosts.error} onRetry={hosts.reload} />
      ) : !hosts.data ? (
        <SkeletonRows rows={5} />
      ) : list.length === 0 ? (
        <EmptyState title="No hosts have reported yet.">
          <p>
            A host appears here after its agent sends its first batch of events. Start the agent with the server URL and the agent token
            (NIGHTJAR_AGENT_TOKEN), then refresh this page.
          </p>
        </EmptyState>
      ) : (
        <table class="table hosts-table">
          <thead>
            <tr>
              <th>Host</th>
              <th class="col-state">Network</th>
              <th class="num-col">Open alerts</th>
              <th class="num-col col-events">Events</th>
              <th class="col-agent">Agent</th>
              <th class="col-time">Last seen</th>
            </tr>
          </thead>
          <tbody>
            {list.map((h) => {
              const href = `/hosts/${encodeURIComponent(h.name)}`;
              const silent = now - new Date(h.last_seen).getTime() > STALE_MS;
              return (
                <tr
                  key={h.name}
                  class="row-link"
                  onClick={(e) => {
                    if ((e.target as HTMLElement).closest("a,button")) return;
                    navigate(href);
                  }}
                >
                  <td>
                    <Link href={href} class="row-title mono">
                      {h.name}
                    </Link>
                    <span class="row-meta-phone muted">
                      <span>{h.isolated ? "Isolated" : "Connected"}</span>
                      <span class="num">{h.open_alerts} open alerts</span>
                      <span>
                        seen <Time iso={h.last_seen} now={now} relative />
                      </span>
                    </span>
                  </td>
                  <td class="col-state">
                    {h.isolated === undefined ? <span class="muted">Unknown</span> : h.isolated ? <strong class="isolated">Isolated</strong> : "Connected"}
                  </td>
                  <td class="num-col num">
                    {h.open_alerts > 0 ? (
                      <Link href={`/alerts?host=${encodeURIComponent(h.name)}`} class="strong">
                        {h.open_alerts}
                      </Link>
                    ) : (
                      <span class="muted">0</span>
                    )}
                  </td>
                  <td class="num-col num col-events">{h.events.toLocaleString()}</td>
                  <td class="col-agent">
                    {h.os} <span class="muted mono">{h.agent_version}</span>
                  </td>
                  <td class="col-time">
                    <Time iso={h.last_seen} now={now} relative />
                    {silent && <span class="cell-sub warn">Silent</span>}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      )}
    </div>
  );
}
