# Contributing to Nightjar

Thanks for helping. This file covers building, testing, adding a detection rule, and the live check on a real Mac.

## Layout

| Path | What it is |
| --- | --- |
| `crates/proto` | The event, process and action types shared by agent and server |
| `crates/agent` | The macOS agent: reads `eslogger`, ships events, runs response actions |
| `crates/server` | Ingest, SQLite storage, process trees, alerts and the REST API |
| `crates/detect` | The rule engine and its tests |
| `rules/macos` | The YAML rule pack the server loads |
| `console/` | The web console (Preact and Vite) |
| `sim/` | A harmless attack simulation and the scripts that check it end to end |
| `tools/loadgen.py` | Synthetic telemetry for measuring ingest throughput |

`docs/architecture.md` explains how the pieces fit together.

## Build and test

You need a stable Rust toolchain (edition 2024, so 1.85 or newer; CI uses 1.96.1). The agent builds only on macOS. The server, engine and shared types also build on Linux.

```sh
cargo build --workspace
cargo test --workspace
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
```

CI runs these four commands on macOS, and builds and tests `nightjar-proto`, `nightjar-detect` and `nightjar-server` on Linux. Run all four before opening a pull request.

One agent test talks to the live kernel and is ignored by default. Run it on a Mac, as root to see every process:

```sh
sudo cargo test -p nightjar-agent --test net_live -- --ignored --nocapture
```

The console:

```sh
cd console
npm ci
npm run build
```

## Run it locally

```sh
export NIGHTJAR_AGENT_TOKEN=$(openssl rand -hex 16) NIGHTJAR_ADMIN_TOKEN=$(openssl rand -hex 16)
cargo run -p nightjar-server -- --listen 127.0.0.1:8740 --db nightjar.db --rules rules
sudo -E cargo run -p nightjar-agent -- run --server http://127.0.0.1:8740 --spool /tmp/nj-spool
```

Tokens must be at least 24 characters and must differ. The agent needs root, and the terminal that starts it needs Full Disk Access, because `eslogger` does. Add `--isolate-dry-run` to the agent if you want isolate actions validated but never loaded.

## Writing a rule

Rules live in `rules/macos/`, one YAML file per rule. Every rule has:

- `id` (lowercase words joined by hyphens, unique across the pack), `title`, `description`, `severity` (`low`, `medium`, `high` or `critical`), `tactic` and MITRE ATT&CK `techniques` (each starting with `T`)
- `false_positives`: at least one real case where the rule could fire on harmless activity, and how to tune it
- `summary`: the one line shown on the alert, with fields such as `{proc.name}` or `{cmdline}`
- exactly one of `when` (a single event), `sequence` (ordered steps within a time window, with `capture` to link steps) or `threshold` (a count within a window, optionally of distinct values)

Start from the closest existing rule. `keychain-dump.yml` is a single event match, `download-then-execute.yml` is a sequence and `mass-rename.yml` is a threshold. Unknown keys and unknown field modifiers are rejected when the rule loads, so a typo fails loudly. A sequence needs at least two steps and a threshold a count of at least 2.

### Add a fixture

Each rule needs tests in `crates/detect/tests/engine.rs` that feed it events and check the result. The `Feed` helper there builds processes and events for you:

1. A positive case: reproduce the technique and assert the alert's rule id (and the summary or event count when they matter).
2. A negative case: the closest harmless activity, asserting no alert. Add common harmless commands to `everyday_commands_raise_nothing` when that fits.
3. For sequences and thresholds, a case just outside the window or just under the count.

Then run:

```sh
cargo test -p nightjar-detect
```

`rule_pack_loads_with_unique_ids` also checks that every rule in the pack loads, has a unique id, a description, false positives and well formed technique ids.

### Add a simulation step

If the technique can be re-enacted harmlessly, add a step to `sim/macos.sh`:

```sh
step <rule-id> "what the step does, in a few words"
<commands>
```

The first word after `step` must be the rule id. The step must not touch the network, add persistence, show a prompt or write outside `/tmp/nj-sim`. Put anything dangerous in a comment or behind `true ||` so it is visible to the sensor but never runs.

## Live simulation check

`sim/live-check.sh` builds the workspace, starts a throwaway server on `127.0.0.1` with fresh tokens, starts the agent with `sudo`, runs `sim/macos.sh`, then asks the server which alerts it raised:

```sh
./sim/live-check.sh
```

It needs a Mac, `sudo`, and Full Disk Access for your terminal. `PORT` overrides the default port 8749. `sim/check.py` prints `PASS`, `MISS` or `DUPLICATE` for each step and `UNEXPECTED` for any alert that no step asked for. The check passes only when every step's rule fired exactly once and nothing else fired. Run it before opening a pull request that changes a rule, the engine or the agent's parsing.

## Pull requests

- Keep each pull request to one change, and say in the description what it fixes or adds and how you tested it.
- For a rule change, include the `live-check.sh` result if you have a Mac to run it on.
- Report false positives and detection gaps with the issue templates. Report security problems privately, as described in `SECURITY.md`.

By contributing you agree that your work is licensed under the Apache License 2.0, as the rest of the project is.
