# Security policy

Nightjar runs as root on endpoints and can kill processes, move files and cut a machine off the network. Bugs in it can matter, so please report them privately.

## Reporting a vulnerability

Use GitHub's private reporting: open the repository's **Security** tab, choose **Report a vulnerability**, or go straight to <https://github.com/joemunene-by/nightjar/security/advisories/new>. The report stays visible only to you and the maintainer until a fix is published.

Please do not open a public issue, pull request or discussion for a vulnerability.

A useful report includes:

- the component (agent, server, detection engine, console, rules or simulation scripts) and the commit you tested
- the steps or a proof of concept, and what an attacker gains
- the macOS version, and whether the agent ran as root with Full Disk Access

Only the latest release and the latest commit on `main` are supported. There are no backported fixes for older versions.

## Scope

In scope:

- `nightjar-agent`: parsing of `eslogger` output, the spool directory, the response actions and their safety checks
- `nightjar-server`: authentication with the agent and admin tokens, ingest, the REST API and SQLite storage
- `nightjar-detect`: anything in a rule file or an event that can crash the engine, make it hang or make it use unbounded memory
- the console in `console/`, for example token handling or script injection through event data
- `sim/` and `tools/` scripts doing anything beyond what they describe

Out of scope:

- A technique that the shipped rules do not detect, or a rule that fires on harmless activity. These are expected gaps in a rule pack, not vulnerabilities. Report them in public with the detection gap or false positive issue templates.
- Attacks that already need root on the endpoint or shell access on the server host.
- Weaknesses in macOS, `eslogger` or `pfctl` themselves. Report those to Apple.
- Running the server on a public network without TLS in front of it. The server speaks plain HTTP and expects a reverse proxy or a private network.

## Safety stance

Response actions are deliberately narrow, and the agent refuses anything it cannot verify:

- **Kill process** sends SIGKILL to one process only. The agent refuses pid 1 and below, itself and its own `eslogger`, and checks the live pidversion (and the start time, when the server sends it) against the target, so a reused pid is never signalled.
- **Quarantine file** moves a single regular file into `/var/db/nightjar/quarantine`, named by its SHA-256 and with permissions removed. It refuses directories, symlinks, special files, anything under `/System`, `/usr`, `/bin` or `/sbin`, and the agent's own files.
- **Isolate host** loads a pf ruleset into its own anchor, `com.apple/000.com.nightjar`, and never edits the main ruleset. Loopback, DHCP, IPv6 neighbour discovery, the Nightjar server, DNS (only when the server is given by name) and any addresses listed in the action stay reachable. The ruleset is validated with `pfctl -n` before it is loaded. Once loaded, the agent makes a new request to the server; if no answer comes, the previous rules come back and the action is reported as failed, so a proxy or a wrong address cannot strand the host. The rules are saved to `/var/db/nightjar/isolation.saved.pf` and a LaunchDaemon loads them again after a restart. A saved file that anyone but root could have written is refused. Start the agent with `--isolate-dry-run` to validate without loading.
- **On Linux** the same four actions follow the same rules, with a pidfd in place of the pidversion check and an nftables table of its own in place of the pf anchor. Isolation is undone at once if the server does not answer through it, and with the systemd units installed it is restored after a restart, before the network comes up; see [docs/linux.md](docs/linux.md#response).
- **Release host** deletes the saved rules, flushes that anchor and releases the pf reference the agent took.

Every action and its result is reported back to the server and logged by the agent.

The simulation in `sim/macos.sh` is harmless by design. Each step produces the telemetry a real technique would, without network access, persistence, prompts or changes outside `/tmp/nj-sim`, which it deletes at the end. Commands that would be dangerous are present only as text (inside an AppleScript comment, or after `true ||` so they never run). `sim/live-check.sh` binds the throwaway server to `127.0.0.1` and stops it on exit.

Run the agent with response actions only on machines you own or are allowed to test.
