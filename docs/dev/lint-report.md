# Lint report

Taken on 18 Dec 2026 with rustc, cargo, rustfmt and clippy 1.96.1 on macOS (aarch64). Other agents were editing source files at the same time, so line numbers and counts are for the tree as it stood at the end of the run. Nothing below has been applied.

## 1. rustfmt

The new `rustfmt.toml` sets `max_width = 135` and `use_small_heuristics = "Max"`. The code is written with long single-line struct literals, chains and `if`/`else` expressions, and rustfmt's default heuristics split those even when they fit. Changed lines reported by `cargo fmt --check` for each setting:

- default (100, default heuristics): 3385
- 120, Max: 404
- 130, Max: 368
- 135, Max: 308
- 140, Max: 315

The last four were measured before `sigma-import.rs`, `hostile.rs` and `network.rs` landed; with those files the 135 setting gives 512. 135 and 140 are within a few lines of each other; 135 was the lowest at every measurement. Part of the remaining diff is code that was already formatted with default rustfmt (for example the top of `crates/agent/src/macos.rs` and the `if let` chain in `crates/agent/src/net.rs`), which the wider setting joins back onto one line.

`cargo fmt --check` with `rustfmt.toml` in place, changed lines per file (removed / added):

- crates/agent/src/macos.rs: 46 / 43
- crates/agent/src/main.rs: 7 / 4
- crates/agent/src/net.rs: 4 / 4
- crates/agent/src/respond.rs: 2 / 5
- crates/agent/tests/net_live.rs: 3 / 9
- crates/detect/src/bin/sigma-import.rs: 13 / 41
- crates/detect/src/fields.rs: 3 / 4
- crates/detect/tests/engine.rs: 7 / 43
- crates/detect/tests/hostile.rs: 23 / 127
- crates/detect/tests/network.rs: 3 / 22
- crates/proto/src/lib.rs: 2 / 7
- crates/server/src/api.rs: 1 / 5
- crates/server/src/main.rs: 4 / 5
- crates/server/src/store.rs: 40 / 35

Files with no diff: crates/detect/src/lib.rs, crates/detect/src/rule.rs, crates/agent/src/ship.rs.

Fix: run `cargo fmt --all` once all agents have finished, then commit that as its own formatting commit.

## 2. Clippy

`cargo clippy --workspace --all-targets`: 2 warnings, 0 errors. Both fail CI, which runs clippy with `-D warnings`.

1. crates/detect/src/lib.rs:59 `clippy::type_complexity` on `windows: HashMap<(usize, String), VecDeque<(DateTime<Utc>, String, i64)>>`. Fix: add `type Window = VecDeque<(DateTime<Utc>, String, i64)>;` (or a small struct for the tuple) and use `HashMap<(usize, String), Window>`.
2. crates/detect/src/lib.rs:98 `clippy::collapsible_if` on `if self.order.len() > CACHE_CAP { if let Some(old) = self.order.pop_front() { ... } }`. Fix: `if self.order.len() > CACHE_CAP && let Some(old) = self.order.pop_front() { self.cache.remove(&old); }` (let chains are stable in edition 2024).

A third warning seen earlier in the run, `collapsible_if` at crates/agent/src/net.rs:106, has already been fixed in the tree.

No `clippy.toml` was added; the defaults are enough once the two warnings above are fixed.

## 3. Tests

`cargo test --workspace --no-fail-fast`: 62 passed, 1 failed, 9 ignored.

- nightjar-agent unit tests: 15 passed
- nightjar-agent tests/net_live.rs: 6 passed, 1 ignored (`live_listener_and_connection_are_reported`, needs a real machine)
- nightjar-detect tests/engine.rs: 12 passed
- nightjar-detect tests/hostile.rs: 13 passed, 8 ignored, 33.6 s in a debug build
- nightjar-detect tests/network.rs: 6 passed, 1 failed
- nightjar-proto unit tests: 3 passed
- nightjar-server unit tests: 7 passed
- nightjar-detect lib, sigma-import bin and doc tests: no tests

Failure: crates/detect/tests/network.rs:118 `loopback_and_inbound_shell_sockets_are_not_flagged`. A shell connecting from 127.0.0.1:50300 to 127.0.0.1:8000 raises one alert, `shell-outbound-tcp-connection`, from the new `rules/linux/shell-outbound-connection.yml`. The test loads every rule under `rules/`, and that rule's `when` has no direction or loopback condition. The macOS rule `shell-outbound-connection` already excludes loopback with `remote_ip|re: '^(127\.|::1$)'`. Fix: add `direction: outbound` and the same `not: remote_ip|re` block to the Linux rule, or have the macOS tests load only `rules/macos`. It still failed after waiting a few minutes for edits to settle.

## 4. What blocks CI from going green

1. `cargo fmt --all --check` fails until `cargo fmt --all` is run (section 1).
2. `cargo clippy --workspace --all-targets -- -D warnings` fails on the two warnings in crates/detect/src/lib.rs (section 2).
3. `cargo test` fails on network.rs:118 on both the macOS and Linux jobs (section 3).
4. There is no `nightjar-rules` binary in crates/detect/src/bin (only `sigma-import.rs`), so the CI workflow has no rule lint or rule test step yet. Add one when that binary exists.

The Linux job builds and tests only nightjar-proto, nightjar-detect and nightjar-server. None of the three uses OS-specific code; the agent calls libproc, Mach task APIs and pf through `extern "C"` without a non-macOS fallback in `respond.rs`, so it stays macOS only.
