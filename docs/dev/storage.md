# Event storage: size, throughput and retention

Measured on 18 Dec 2026 on an Apple M4 Mac mini (macOS 26.6), bundled SQLite 3.50.2 through rusqlite 0.37, release build. The harness is a scratch crate that path-depends on `crates/proto` and copies the server's schema and ingest path (`Store::ingest`, `apply_to_process_table`); it is not part of the repository. Other jobs were running on the machine during the runs (load average 6-12), so wall-clock throughput is noisy. CPU time per event is the steadier comparison and is reported next to it.

## 1. Workload

The same mix as `tools/loadgen.py`: 8 hosts, 40 batches each, every command is fork, exec, three file writes and exit. That gives 161,280 events, the same count as the end-to-end load test. Events carry the fields a real Endpoint Security record has and loadgen leaves empty: a start time, a tty, a responsible process and a 40 hex cdhash that is fixed per binary.

The full JSON variant lands at 865 bytes per event, against 890 measured on the real server, so the shape is close.

Throughput here is the storage layer alone (serialise, insert event, update the process table, commit per 504-event batch, WAL with `synchronous = NORMAL`). It excludes HTTP, gzip and detection, which is why it is higher than the 57,700 events/s seen end to end.

## 2. Variants

- **Full**: what the server stores today, the whole `Event` as JSON text.
- **ActorRef**: the actor process is replaced by its key and stored once per image in an `images (host, key, body)` table.
- **ActorTargetRef**: as ActorRef, and the exec or fork target is also stored once and referenced.
- **Zstd**: the full JSON compressed per row with zstd level 3, no dictionary.
- **ZstdDict**: the full JSON compressed per row with zstd level 3 and a 16 KB dictionary trained on 2,016 sample events.
- **ActorRefZstdDict**: ActorRef with the dictionary.
- **ZstdDictCols**: ZstdDict plus four plain columns for hunting: `actor_path`, `target_path`, `args` and `file`.

## 3. Results

| Variant | DB bytes | Bytes per event | Ingest events/s, median of 5 (min-max) | CPU us per event | Hunt query ms | Load 20,000 events ms |
|---|---:|---:|---:|---:|---:|---:|
| Full | 139,567,104 | 865 | 86,637 (74,733-98,069) | 8.95 | 43 | 34 |
| ActorRef | 105,406,464 | 654 | 90,427 (65,882-91,741) | 10.31 | 29 | 74 |
| ActorTargetRef | 87,011,328 | 540 | 86,748 (62,995-90,845) | 9.87 | 32 | 73 |
| Zstd | 101,572,608 | 630 | 75,848 (69,068-89,317) | 10.78 | 122 | 57 |
| ZstdDict | 51,638,272 | 320 | 133,580 (110,069-137,582) | 7.03 | 84 | 37 |
| ActorRefZstdDict | 71,036,928 | 440 | 93,131 (84,980-97,243) | 9.77 | 178 | 79 |
| ZstdDictCols | 57,057,280 | 354 | 124,450 (103,080-126,769) | 7.34 | 8 | 37 |

DB bytes is the file after `wal_checkpoint(TRUNCATE)`. Rounds were interleaved (every variant once per round, five rounds) so background load hit all variants alike. The hunt query counts every exec of `/usr/bin/git` across all hosts (3,452 hits in each variant): `json_extract` on the body for the JSON variants, a join to `images` for ActorTargetRef, decoding every exec row in Rust for the compressed ones, and a plain column comparison for ZstdDictCols. "Load 20,000 events" reads one host's events back into `Event` values, the path `events_for` and `recent_events` take.

Mean stored body, before table and index overhead: full JSON 560 B, actor ref 244 B, actor and target ref 139 B, zstd 327 B, zstd with dictionary 47 B.

The dictionary was also tried on events it had not seen, with different home directory, binaries, signing ids and tty substituted: 601 B raw, 353 B with plain zstd, 111 B with the dictionary. Synthetic events are more regular than real ones, so 47 B is a best case; the unseen-path figure is the more honest guide.

Where the bytes go in the Full variant: the `events` table is 110.4 MB of the 139.6 MB. The three event indexes take 17.9 MB (111 B per event) and the process table with its two indexes 11.3 MB (70 B per event). Those 181 B per event are the same in every variant, which is why compression stops paying off quickly below about 350 B per event.

## 4. What the numbers say

- Storing the actor once (option b) saves 24% with the actor alone and 38% with the target as well. In this workload every image appears in only about three events, so there is little repetition to remove, and the `images` table (20.9 MB) mostly duplicates the `processes` table. A long-lived process that emits many file or network events would gain more, but reads get twice as slow (73-74 ms against 34 ms) because every event needs one or two lookups to be rebuilt.
- Plain zstd per row (option c without a dictionary) saves only 27%: a 560 byte JSON document is too short for zstd to find much repetition inside it, and it costs CPU.
- zstd with a trained dictionary saves 63% (865 to 320 B per event), uses about 20% less CPU per event than today because SQLite writes far fewer pages, and reads back at the same speed. What it loses is SQL over the body: an ad hoc `json_extract` hunt now means decoding in Rust (84 ms against 43 ms here).
- Adding four plain hunting columns next to the compressed body costs 34 B per event and turns the git hunt into 8 ms, five times faster than `json_extract` on today's schema, before any index on them.

## 5. Recommendation

ZstdDictCols: compress the body with a trained zstd dictionary and promote the fields analysts filter on (`actor_path`, `target_path`, `args`, `file`) to plain columns.

- **Size**: 354 B per event against 865, 2.4 times smaller. At the end-to-end rate of 57,700 events/s that is about 20 MB of new data per second instead of 50 MB.
- **CPU**: 7.34 us per event against 8.95 for the storage path, so ingest does not get slower.
- **Hunting**: common hunts (process path, command line, file path) get faster through the columns. Hunts on a field that is not promoted need a decode in Rust. The fix for that is to promote the field, not to give up compression.
- **Operational cost**: the dictionary becomes part of the data. Every row records which dictionary compressed it, and a dictionary is never deleted while rows reference it. Real telemetry must be re-measured before this is final (see step 1 below).

Option b is not recommended: it saves less, slows every read, and couples retention to reference counting, because an image row could only be deleted once no surviving event points at it.

## 6. Migration plan

1. Record a real agent capture (a few hours on a developer Mac) and rerun the harness on it to confirm the ratio before writing any server code.
2. Add `zstd = "0.13"` to `crates/server` (0.13.3 is already in the local cargo cache; it builds libzstd from C).
3. Schema version 2, under `PRAGMA user_version`:
   - `CREATE TABLE dicts (id INTEGER PRIMARY KEY, created TEXT NOT NULL, body BLOB NOT NULL)`.
   - On `events`: add `enc INTEGER NOT NULL DEFAULT 0` (0 is JSON text, otherwise the `dicts.id` that compressed it), `actor_path`, `target_path`, `args`, `file`.
   - `ALTER TABLE ADD COLUMN` with a default is instant in SQLite, so the upgrade does not rewrite existing rows.
4. Write path: the first time the server starts on version 2, train a dictionary from the latest 5,000 JSON bodies (or ship a default one built from the capture), store it in `dicts`, and compress every new body with it. `Store` keeps one `zstd::bulk::Compressor` and one `Decompressor` per dictionary id.
5. Read path: one helper used by `events_by_id`, `events_for`, `recent_events` and `process_start_time` decodes by `enc`. Old rows stay readable as they are.
6. Old rows are not rewritten. Retention ages them out; a backfill in batches can be added later if the space is needed sooner.
7. Retraining: a new dictionary gets a new id; old rows keep pointing at the one they were written with.

## 7. Retention

`crates/server/src/retention.rs` deletes events older than a cutoff in batches of 2,000 rows per statement, per host, with a 10 ms pause between batches. Each batch is a single `DELETE`, so it commits on its own and ingest never waits longer than one batch for the write lock. It runs on its own connection; rusqlite gives every connection a 5 second busy timeout, so ingest waits instead of failing.

Rules:

- An event older than the cutoff is deleted unless an alert lists it in `alerts.events`. Alerts are never deleted.
- A process row is deleted when it exited before the cutoff, no alert names it, and it has no live child (a child with no exit that has not exec'd into another image).
- An image that exec'd into another image never receives an exit event. It is deleted once the image that replaced it is gone and it started before the cutoff, so an alerted image keeps its exec chain.

The delete uses the `events_host_time` index (`SEARCH events USING COVERING INDEX events_host_time (host=? AND time<?)`).

Measured on a database holding the 161,280 events above, all 40 days old, with a 30 day policy:

| Run | Result |
|---|---|
| Pass with no ingest running | 161,280 events and 53,760 processes deleted in 2.95 s (54,725 events/s). 8 live shells kept. Incremental vacuum released 34,310 pages; the file went from 140.8 MB to 57 KB |
| Ingest alone, 640 batches of 504 events | p50 3.4 ms, p95 18.3 ms, p99 20.9 ms, max 23.3 ms |
| Ingest while a pass runs, 960 batches | p50 3.5 ms, p95 19.4 ms, p99 23.7 ms, max 51.5 ms |
| The pass during that ingest | 161,280 events and 53,760 processes in 4.23 s (38,135 events/s) |

The worst ingest batch went from 23 ms to 52 ms while a pass ran; p99 barely moved.

Open questions for the lead:

- Ancestors of an alerted process are not protected. If its parent shell exited before the cutoff, the alert's process tree loses that ancestor. Option 1: keep it as is. Option 2: also keep the parent chain of every alerted process (a recursive CTE in the process delete).
- A process whose exit event never arrived (agent restart, dropped event, host retired) is never deleted. Option 1: accept it. Option 2: also delete processes that started before a second, longer cutoff and that no event or alert still references.
- `hosts.events` counts every event ever ingested and is not reduced by retention. The `actions` table is not pruned.

## 8. Incremental vacuum and upgrades

Deleting rows does not shrink an SQLite file; freed pages go on the freelist and are reused by later inserts. `PRAGMA auto_vacuum = INCREMENTAL` lets `PRAGMA incremental_vacuum(N)` hand free pages back to the filesystem, and `run_pass` does that at the end of every pass.

The setting only takes effect on a database whose tables do not exist yet, or after a full `VACUUM`. Setting the pragma on an existing database is silently ignored (a unit test checks this). For Nightjar that means:

- **New databases**: put `PRAGMA auto_vacuum = INCREMENTAL;` as the first line of `SCHEMA` in `store.rs`, before any `CREATE TABLE`.
- **Existing databases** (every `nightjar.db` created so far): retention still works and the file stops growing at a steady state because new rows reuse freed pages, but it never shrinks. To shrink it, run `retention::convert_to_incremental` once with the server stopped, or `sqlite3 nightjar.db "PRAGMA auto_vacuum = INCREMENTAL; VACUUM;"`. On the 140 MB test database this took 1.79 s, and the WAL grew to 139 MB during the `VACUUM`. SQLite also builds the copy in a temporary file, so plan for two to three times the database size in free disk. It holds the write lock throughout, so it does not belong in the background task.

`retention::stats` reports rows per table, logical database size, free page bytes, WAL size, the auto_vacuum mode and the oldest event (one index seek per host).
