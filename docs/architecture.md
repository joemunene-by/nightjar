# Nightjar architecture

Nightjar is an endpoint detection and response system: an agent on each machine records what processes do, a server stores that telemetry, rebuilds process trees, runs detection rules over every event as it arrives, and sends response actions back to the agent.

```
 endpoint                                   server
 +---------------------------+   HTTPS    +------------------------------------+
 | eslogger (Apple, signed)  |  gzip JSON | ingest  ->  SQLite (events,        |
 |   | JSON lines            | ---------> |             processes, alerts)     |
 | nightjar-agent            |            |    |                               |
 |   parse -> Event schema   | <--------- |    v                               |
 |   batch, spool on outage  |  actions   | detection engine (YAML rules)      |
 +---------------------------+            | REST API  ->  console               |
                                          +------------------------------------+
```

## 1. Telemetry on macOS

Commercial EDRs read the kernel's Endpoint Security feed, which requires an entitlement Apple grants only to approved vendors. Apple also ships `/usr/bin/eslogger`, a signed tool that holds that entitlement and prints the same messages as JSON. The agent runs it as a child process, so Nightjar sees the same feed without its own entitlement. It needs root and Full Disk Access for the terminal or launchd job that starts it.

The agent subscribes to exec, fork, exit, file create, rename, unlink and close (kept only when the file was modified), signals, task port access, remote thread creation, background item registration, sudo, su, authentication and login events. Each record is mapped into one platform neutral `Event` (`crates/proto`). Environment variables are dropped before anything leaves the host.

Facts the mapping depends on, each covered by a test:

- A process image is identified by pid plus pidversion. pidversion changes on every exec, so an image key never collides after pid reuse, and the exec event links the old image to the new one.
- Endpoint Security reports `exit` as a raw wait status. The agent decodes it into an exit code or the signal that killed the process.
- Every arm64 binary carries at least an ad hoc signature. The agent reads the `CS_ADHOC` flag so an ad hoc signed payload counts as unsigned, as it would in a commercial product.
- File events report `/private/tmp/...` while command lines say `/tmp/...`. The detection engine canonicalises both.
- Endpoint Security has no TCP or UDP events. Network activity comes from polling the kernel's socket tables.

## 2. Shipping

Events go to the server in batches of up to 500 or once a second, gzip compressed, authenticated with the agent token. Each agent start generates a session id, and the server deduplicates on host, session and sequence number, so a retried batch is stored once. When the server is unreachable the batch is written to a spool directory and delivered oldest first once it returns. In a live test the server was stopped for several seconds while the agent ran; eight spooled batches were delivered in order afterwards and all 610 events arrived. An agent with nothing to report checks in every 5 seconds, because response actions are delivered in the reply.

That check-in doubles as a heartbeat. Once a minute the server looks for hosts that have not been heard from for `--silent-after-mins` (5 by default, 0 turns it off) and raises one `agent-silent` alert per silence. This covers what the tampering rules cannot: an agent that is killed with `SIGKILL` or frozen with `SIGSTOP` cannot report anything about it, but its silence shows. The same alert also fires when a machine is shut down or loses its network, so its severity is medium. A host is alerted again only after it has reported since its last silence alert. On the first start after an upgrade, hosts that are already silent each raise one alert.

## 3. Process trees

The server keeps a `processes` table keyed by host and image key. Fork adds a child image; exec adds the new image, records its arguments and working directory, and marks the old image as replaced. When the tree is drawn, a fork child that immediately exec'd is shown as the program it became, with the earlier images listed as its exec chain, so `zsh > curl` reads the way an analyst expects instead of `zsh > zsh > curl`.

## 4. Detection

Rules live in `rules/<platform>/*.yml`, and the folder sets the platforms a rule runs on unless the rule lists `platforms` itself. The field syntax follows Sigma (`field|modifier: value`, a list means any of, `any:`, `all:` and `not:` blocks) so detection engineers can read them without learning a new language. Three kinds of rule are supported:

- **Single event**: one event matches. Fields can reach the process's lineage: `parent.name`, `ancestors.path`, signing state and the parent's command line.
- **Sequence**: ordered steps within a time window, scoped to the host or to one process, with captured values. For example, a file written by curl into `/tmp`, then that same path executed.
- **Threshold**: at least N matching events, or N distinct values, grouped by a field within a window. For example, 40 renames of distinct files by one process in 10 seconds.

The engine keeps an in-memory cache of process images and falls back to the server's process table for images it has not seen since it started. A single event rule fires once per process and summary, so `sh` handing off to `bash` produces one alert, not two.

Every rule carries ATT&CK technique ids, a description and known false positives, and `sim/` re-enacts each technique harmlessly so detections are proven against real telemetry, not only unit tests.
