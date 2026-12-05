//! Hostile-input properties for rule parsing, glob compilation, render() and the engine.
//! Tests marked `` demonstrate open defects; run them with
//! `cargo test -p nightjar-detect --test hostile -- --ignored --test-threads=1`.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use nightjar_detect::rule::glob_regex;
use nightjar_detect::{Ctx, Engine, Lineage, ProcInfo, Rule, render};
use nightjar_proto::{Body, Event, ProcKey, Process, Signing};

struct Counting;

// Per thread, so tests running alongside a memory test do not count toward its budget.
thread_local! {
    static LIVE: std::cell::Cell<isize> = const { std::cell::Cell::new(0) };
}

fn count(d: isize) {
    let _ = LIVE.try_with(|c| c.set(c.get() + d));
}
static MEM_LOCK: Mutex<()> = Mutex::new(());

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        count(l.size() as isize);
        unsafe { System.alloc(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        count(-(l.size() as isize));
        unsafe { System.dealloc(p, l) }
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        count(n as isize - l.size() as isize);
        unsafe { System.realloc(p, l, n) }
    }
}

#[global_allocator]
static A: Counting = Counting;

fn live_mb() -> f64 {
    LIVE.with(|c| c.get()) as f64 / (1 << 20) as f64
}

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
    fn pick<'a, T>(&mut self, xs: &'a [T]) -> &'a T {
        &xs[self.below(xs.len())]
    }
    fn hostile_char(&mut self) -> char {
        const ODD: &[char] = &[
            '\0',
            '{',
            '}',
            '[',
            ']',
            '(',
            ')',
            '*',
            '?',
            '\\',
            '^',
            '$',
            '.',
            '|',
            '+',
            '/',
            ':',
            '#',
            '&',
            '!',
            '%',
            '@',
            '`',
            '"',
            '\'',
            '\n',
            '\t',
            '\r',
            ' ',
            '-',
            'é',
            'ß',
            'İ',
            'ǅ',
            'K',
            'ﬀ',
            '\u{200b}',
            '\u{feff}',
            '\u{10ffff}',
            '😀',
            '中',
            '\u{0301}',
            '\u{7f}',
            '\u{85}',
            '\u{2028}',
        ];
        match self.below(3) {
            0 => *self.pick(ODD),
            1 => (b'a' + self.below(26) as u8) as char,
            _ => char::from_u32(self.below(0x11_0000) as u32).unwrap_or('\u{fffd}'),
        }
    }
    fn hostile_string(&mut self, max: usize) -> String {
        (0..self.below(max + 1)).map(|_| self.hostile_char()).collect()
    }
}

fn rule_yaml(id: &str, summary: &str, logic: &str) -> String {
    format!(
        "id: {id}\ntitle: t\ndescription: d\nseverity: low\ntactic: x\ntechniques: [T1]\nfalse_positives: [none]\nsummary: {}\n{logic}",
        serde_json::to_string(summary).unwrap()
    )
}

fn shipped_rules() -> Vec<String> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../rules/macos");
    let mut out: Vec<String> = std::fs::read_dir(dir).unwrap().map(|e| std::fs::read_to_string(e.unwrap().path()).unwrap()).collect();
    out.sort();
    out
}

fn proc(key: &str, parent: Option<&str>, path: &str) -> Process {
    let pid = key.split('.').next().and_then(|p| p.parse().ok()).unwrap_or(1);
    Process {
        key: ProcKey(key.into()),
        pid,
        ppid: 1,
        parent: parent.map(|p| ProcKey(p.into())),
        responsible: None,
        path: path.into(),
        uid: 501,
        euid: 501,
        start_time: None,
        tty: None,
        signing: Signing::default(),
    }
}

fn ev(host: &str, t: i64, actor: Process, body: Body) -> Event {
    Event { host: host.into(), seq: 0, time: DateTime::<Utc>::from_timestamp(t, 0).unwrap(), actor, body }
}

fn exec(host: &str, t: i64, actor: Process, target: Process, args: Vec<String>) -> Event {
    ev(host, t, actor, Body::Exec { target, args, cwd: Some("/tmp".into()), script: None })
}

fn no_panic<T>(what: &str, f: impl FnOnce() -> T) -> T {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(v) => v,
        Err(e) => {
            let msg = e.downcast_ref::<String>().cloned().or_else(|| e.downcast_ref::<&str>().map(|s| s.to_string()));
            panic!("panicked on {what}: {msg:?}")
        }
    }
}

#[test]
fn mutated_rules_never_panic() {
    let seeds = shipped_rules();
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    for i in 0..4000 {
        let mut chars: Vec<char> = rng.pick(&seeds).chars().collect();
        for _ in 0..1 + rng.below(8) {
            let at = rng.below(chars.len());
            match rng.below(4) {
                0 => chars[at] = rng.hostile_char(),
                1 => chars.insert(at, rng.hostile_char()),
                2 => {
                    chars.remove(at);
                }
                _ => {
                    let n = rng.below(40);
                    let start = rng.below(chars.len());
                    let chunk: Vec<char> = chars[start..(start + n).min(chars.len())].to_vec();
                    chars.splice(at..at, chunk);
                }
            }
        }
        let text: String = chars.into_iter().collect();
        no_panic(&format!("mutation {i}: {text:?}"), || Rule::parse(&text).is_ok());
    }
}

#[test]
fn deep_and_aliased_yaml_is_rejected_quickly() {
    let deep_not = rule_yaml("d", "s", &format!("when: {}kind: exec{}", "{not: ".repeat(5000), "}".repeat(5000)));
    let deep_any = rule_yaml("d", "s", &format!("when: {}{{kind: exec}}{}", "{any: [".repeat(5000), "]}".repeat(5000)));
    let deep_flow = format!("{}{}", "[".repeat(100_000), "]".repeat(100_000));
    let mut laughs = String::from("a0: &a0 [x, x, x, x, x, x, x, x, x, x]\n");
    for i in 1..12 {
        let p = i - 1;
        laughs.push_str(&format!("a{i}: &a{i} [*a{p}, *a{p}, *a{p}, *a{p}, *a{p}, *a{p}, *a{p}, *a{p}, *a{p}, *a{p}]\n"));
    }
    let laughs_rule = rule_yaml("d", "s", &format!("when:\n  kind: exec\n  args: *a11\n{laughs}"));
    for (name, y) in [("deep not", deep_not), ("deep any", deep_any), ("deep flow", deep_flow), ("billion laughs", laughs_rule)] {
        let t = Instant::now();
        let r = no_panic(name, || Rule::parse(&y));
        assert!(r.is_err(), "{name} was accepted");
        assert!(t.elapsed() < Duration::from_secs(5), "{name} took {:?}", t.elapsed());
    }
}

#[test]
fn nesting_just_under_the_yaml_limit_compiles_and_evaluates() {
    let depth = 60;
    let y = rule_yaml("d", "s", &format!("when: {}{{kind: exec}}{}", "{not: ".repeat(depth), "}".repeat(depth)));
    let rule = Rule::parse(&y).unwrap();
    let mut eng = Engine::new(vec![rule]);
    let e = exec("h", 1_700_000_000, proc("1.1", None, "/bin/sh"), proc("1.2", Some("1.1"), "/bin/ls"), vec!["ls".into()]);
    assert_eq!(eng.evaluate(&e, 1, &()).len(), 1, "an even number of nots keeps the match");
}

#[test]
fn random_glob_patterns_compile_and_match_their_own_literal() {
    let mut rng = Rng(42);
    for _ in 0..20_000 {
        let g = rng.hostile_string(24);
        let re = no_panic(&format!("glob {g:?}"), || glob_regex(&g)).unwrap_or_else(|e| panic!("glob {g:?} failed: {e}"));
        if !g.contains(['*', '?']) {
            assert!(re.is_match(&g), "glob {g:?} does not match itself (regex {re})");
        }
        let star = format!("{g}*");
        let re = glob_regex(&star).unwrap();
        if !g.contains(['*', '?']) {
            assert!(re.is_match(&format!("{g}tail")));
            assert!(!re.is_match(&format!("{g}a/b")), "single star crossed a slash in {star:?}");
        }
    }
}

#[test]
fn glob_and_regex_modifiers_survive_hostile_values_in_rules() {
    let mut rng = Rng(7);
    for _ in 0..3000 {
        let v = rng.hostile_string(16);
        let modifier = rng.pick(&["glob", "re", "contains", "startswith", "endswith", "re|all", "glob|all", "exists", "gt", "lt"]);
        let logic = format!("when:\n  kind: exec\n  args|{modifier}: {}\n", serde_json::to_string(&v).unwrap());
        let y = rule_yaml("r", "s", &logic);
        let Ok(rule) = no_panic(&format!("{modifier} {v:?}"), || Rule::parse(&y)) else { continue };
        let mut eng = Engine::new(vec![rule]);
        let e = exec("h", 1_700_000_000, proc("1.1", None, "/bin/sh"), proc("1.2", Some("1.1"), &v), vec![v.clone(), v.repeat(3)]);
        no_panic(&format!("eval {modifier} {v:?}"), || eng.evaluate(&e, 1, &()));
    }
}

#[test]
fn oversized_regexes_are_rejected_without_hanging() {
    let cases = [
        r"(?:a{1000}){1000}".to_string(),
        r"\w{5000}".to_string(),
        r"[\p{L}\p{N}]{3000}".to_string(),
        format!("{}a{}", "(".repeat(400), ")".repeat(400)),
        "x".repeat(2_000_000),
    ];
    for re in cases {
        let y = rule_yaml("r", "s", &format!("when:\n  cmdline|re: {}\n", serde_json::to_string(&re).unwrap()));
        let t = Instant::now();
        assert!(Rule::parse(&y).is_err(), "regex of {} bytes was accepted", re.len());
        assert!(t.elapsed() < Duration::from_secs(10), "rejecting took {:?}", t.elapsed());
    }
    let huge_glob = "ab?*".repeat(200_000);
    let t = Instant::now();
    let _ = glob_regex(&huge_glob);
    assert!(t.elapsed() < Duration::from_secs(10), "huge glob took {:?}", t.elapsed());
}

#[test]
fn largest_accepted_regex_matches_a_long_argument_in_bounded_time() {
    let mut n = 1;
    let mut accepted = None;
    while n < 1 << 16 {
        let pat = format!(r"(?:\w|\d){{{n}}}z");
        match Rule::parse(&rule_yaml("r", "s", &format!("when:\n  cmdline|re: {}\n", serde_json::to_string(&pat).unwrap()))) {
            Ok(r) => accepted = Some((n, r)),
            Err(_) => break,
        }
        n *= 2;
    }
    let (n, rule) = accepted.expect("some size must be accepted");
    let mut eng = Engine::new(vec![rule]);
    let arg = "é".repeat(256 * 1024);
    let e = exec("h", 1_700_000_000, proc("1.1", None, "/bin/sh"), proc("1.2", Some("1.1"), "/bin/x"), vec![arg]);
    let t = Instant::now();
    eng.evaluate(&e, 1, &());
    let took = t.elapsed();
    eprintln!("repetition {n} accepted; 512 KiB cmdline evaluated in {took:?}");
    assert!(took < Duration::from_secs(20), "one event took {took:?}");
}

#[test]
fn hostile_durations_never_panic_for_sane_digit_counts() {
    for w in ["", "s", "1", "-1s", "1.5m", "1 s", "1d", "0s", "1ms", "١s", "1ｓ", "4294967296s", "99999999999m", "\u{0}"] {
        let y = rule_yaml(
            "r",
            "s",
            &format!("threshold:\n  when: {{kind: exec}}\n  by: host\n  count: 2\n  within: {}\n", serde_json::to_string(w).unwrap()),
        );
        no_panic(w, || Rule::parse(&y).is_ok());
    }
}

fn ctx_for<'a>(e: &'a Event, subject: ProcInfo) -> Ctx<'a> {
    Ctx { ev: e, actor: subject.clone(), parent: Some(subject.clone()), ancestors: vec![subject.clone()], subject }
}

#[test]
fn render_survives_unbalanced_braces_and_multibyte() {
    let mut rng = Rng(99);
    let fields = ["proc.name", "path", "cmdline", "args", "parent.path", "ancestors.args", "detail.a.b", "", "{", "proc.", "😀"];
    let long = "😀ß\0".repeat(1000);
    let target = proc("2.2", Some("1.1"), &long);
    let e = exec("h", 1_700_000_000, proc("1.1", None, &long), target.clone(), vec![long.clone(), "x".into()]);
    let info = ProcInfo::from_process(&target, vec![long.clone()]);
    for _ in 0..20_000 {
        let mut t = String::new();
        let mut holes = 0;
        for _ in 0..rng.below(12) {
            match rng.below(5) {
                0 => t.push('{'),
                1 => t.push('}'),
                2 => {
                    t.push_str(&format!("{{{}}}", rng.pick(&fields)));
                    holes += 1;
                }
                _ => t.push_str(&rng.hostile_string(6)),
            }
        }
        let ctx = ctx_for(&e, info.clone());
        let out = no_panic(&format!("template {t:?}"), || render(&t, &ctx));
        if !t.contains('{') {
            assert_eq!(out, t);
        }
        let opens = t.matches('{').count();
        assert!(
            out.chars().count() <= t.chars().count() + 240 * opens.max(holes),
            "template {t:?} rendered {} chars",
            out.chars().count()
        );
    }
    let ctx = ctx_for(&e, info);
    assert_eq!(render("{path}", &ctx).chars().count(), 240, "long values are cut on a character boundary");
}

#[test]
fn random_events_never_panic_through_the_shipped_pack() {
    let mut eng = Engine::load_dir(&Path::new(env!("CARGO_MANIFEST_DIR")).join("../../rules")).unwrap();
    let mut rng = Rng(1234);
    let names = ["curl", "osascript", "sh", "python3", "security", "launchctl", "id", "whoami", "😀", "", ".", "/"];
    for i in 0..20_000i64 {
        let key = format!("{}.{}", rng.below(8), rng.below(3));
        let parent = format!("{}.{}", rng.below(8), rng.below(3));
        let path = format!("/{}/{}", rng.hostile_string(6), rng.pick(&names));
        let actor = proc(&key, Some(&parent), &path);
        let t = 1_700_000_000 + rng.below(1000) as i64 - 500;
        let body = match rng.below(9) {
            0 | 1 => Body::Exec {
                target: proc(&format!("{}.{}", rng.below(8), rng.below(3)), Some(&key), &path),
                args: (0..rng.below(6)).map(|_| rng.hostile_string(30)).collect(),
                cwd: Some(rng.hostile_string(8)),
                script: None,
            },
            2 => Body::Fork { child: proc(&format!("{}.9", rng.below(8)), Some(&key), &path) },
            3 => Body::FileCreate { path: format!("/tmp/{}", rng.hostile_string(10)) },
            4 => Body::FileRename {
                from: rng.hostile_string(10),
                to: format!("/Users/a/Library/LaunchAgents/{}.plist", rng.hostile_string(5)),
            },
            5 => Body::Network {
                protocol: "tcp".into(),
                local: rng.hostile_string(8),
                remote: format!("[{}]:{}", rng.hostile_string(5), rng.hostile_string(3)),
                direction: nightjar_proto::Direction::Outbound,
            },
            6 => Body::Other {
                name: rng.hostile_string(5),
                detail: serde_json::json!({"a": {"b": rng.hostile_string(5)}, "c": [1, 2]}),
            },
            7 => Body::Persistence {
                mechanism: "launch_agent".into(),
                item: rng.hostile_string(10),
                program: Some(format!("/tmp/{}", rng.hostile_string(4))),
            },
            _ => Body::Auth { method: rng.hostile_string(4), user: None, success: rng.below(2) == 0 },
        };
        let e = ev(&format!("h{}", rng.below(3)), t, actor, body);
        no_panic(&format!("event {i}"), || eng.evaluate(&e, i, &()));
    }
}

#[test]
fn long_args_with_nul_and_unicode_are_handled() {
    let mut eng = Engine::load_dir(&Path::new(env!("CARGO_MANIFEST_DIR")).join("../../rules")).unwrap();
    let big = format!("curl \0 {} | sh", "İ".repeat(200_000));
    let shell = proc("10.1", Some("1.1"), "/bin/zsh");
    let e =
        exec("h", 1_700_000_000, shell.clone(), proc("11.1", Some("10.1"), "/bin/sh"), vec!["sh".into(), "-c".into(), big.clone()]);
    let t = Instant::now();
    let alerts = eng.evaluate(&e, 1, &());
    eprintln!("shipped pack on a {} KiB argv: {:?}", big.len() / 1024, t.elapsed());
    assert!(t.elapsed() < Duration::from_secs(10), "took {:?}", t.elapsed());
    for a in alerts {
        assert!(a.summary.chars().count() < 4000, "{} carried a {}-char summary", a.rule, a.summary.len());
    }
}

#[test]
fn lineage_cycles_terminate() {
    let rule = Rule::parse(&rule_yaml("r", "{parent.path}", "when:\n  ancestors.name: never\n")).unwrap();
    let mut eng = Engine::new(vec![rule]);
    let selfish = proc("5.5", Some("5.5"), "/bin/a");
    eng.evaluate(&ev("h", 1, selfish.clone(), Body::Exit { status: 0, signal: None }), 1, &());
    let a = proc("6.1", Some("7.1"), "/bin/a");
    let b = proc("7.1", Some("6.1"), "/bin/b");
    eng.evaluate(&ev("h", 2, b, Body::Exit { status: 0, signal: None }), 2, &());
    eng.evaluate(&ev("h", 3, a, Body::Exit { status: 0, signal: None }), 3, &());

    struct Endless(Cell<usize>);
    impl Lineage for Endless {
        fn lookup(&self, _: &str, key: &str) -> Option<ProcInfo> {
            self.0.set(self.0.get() + 1);
            let n: u64 = key.parse().unwrap_or(0);
            Some(ProcInfo::from_process(&proc(&format!("{n}"), Some(&format!("{}", n + 1)), "/bin/x"), vec!["x".repeat(1000)]))
        }
    }
    let l = Endless(Cell::new(0));
    let t = Instant::now();
    eng.evaluate(&ev("h", 4, proc("100", Some("101"), "/bin/x"), Body::Exit { status: 0, signal: None }), 4, &l);
    assert!(l.0.get() <= 40, "{} lineage lookups for one event", l.0.get());
    assert!(t.elapsed() < Duration::from_secs(2));

    struct Ring;
    impl Lineage for Ring {
        fn lookup(&self, _: &str, key: &str) -> Option<ProcInfo> {
            let n: u64 = key.parse().unwrap_or(0);
            Some(ProcInfo::from_process(&proc(&format!("{n}"), Some(&format!("{}", (n + 1) % 3 + 200)), "/bin/x"), vec![]))
        }
    }
    eng.evaluate(&ev("h", 5, proc("200", Some("201"), "/bin/x"), Body::Exit { status: 0, signal: None }), 5, &Ring);
}

#[test]
fn extreme_timestamps_do_not_panic_window_arithmetic() {
    let seq =
        Rule::parse(&rule_yaml("s", "s", "sequence:\n  within: 10m\n  steps:\n    - when: {kind: exec}\n    - when: {kind: exit}\n"))
            .unwrap();
    let thr = Rule::parse(&rule_yaml(
        "t",
        "s",
        "threshold:\n  when: {kind: exec}\n  by: host\n  count: 3\n  within: 1h\n  distinct: proc.path\n",
    ))
    .unwrap();
    let mut eng = Engine::new(vec![seq, thr]);
    let times = [DateTime::<Utc>::MIN_UTC, DateTime::<Utc>::MAX_UTC, DateTime::<Utc>::UNIX_EPOCH, DateTime::<Utc>::MIN_UTC];
    for (i, t) in times.into_iter().enumerate() {
        let mut e = exec("h", 0, proc("1.1", None, "/bin/sh"), proc("1.2", Some("1.1"), &format!("/bin/{i}")), vec![]);
        e.time = t;
        no_panic("exec at extreme time", || eng.evaluate(&e, i as i64, &()));
        let mut x = ev("h", 0, proc("1.2", None, "/bin/sh"), Body::Exit { status: 0, signal: None });
        x.time = t;
        no_panic("exit at extreme time", || eng.evaluate(&x, i as i64, &()));
    }
}

#[test]

fn huge_within_is_an_error_not_a_panic() {
    let y = rule_yaml("r", "s", "threshold:\n  when: {kind: exec}\n  by: host\n  count: 2\n  within: 5124095576030432h\n");
    let r = catch_unwind(|| Rule::parse(&y).is_err());
    assert!(matches!(r, Ok(true)), "parse panicked or accepted a wrapped duration");
}

#[test]

fn out_of_range_within_is_rejected_at_load() {
    let y = rule_yaml("r", "s", "threshold:\n  when: {kind: exec}\n  by: host\n  count: 2\n  within: 9300000000000000s\n");
    let Ok(rule) = Rule::parse(&y) else { return };
    let mut eng = Engine::new(vec![rule]);
    let mut fired = 0;
    for i in 0..3 {
        let e = exec("h", 1_700_000_000 + i, proc("1.1", None, "/bin/sh"), proc(&format!("2.{i}"), Some("1.1"), "/bin/x"), vec![]);
        fired += eng.evaluate(&e, i, &()).len();
    }
    assert!(fired > 0, "rule loaded but can never fire");
}

#[test]

fn sequence_partials_cannot_be_flushed_by_decoys() {
    let mut eng = Engine::load_dir(&Path::new(env!("CARGO_MANIFEST_DIR")).join("../../rules")).unwrap();
    let curl = proc("300.1", Some("200.1"), "/usr/bin/curl");
    let py = proc("301.1", Some("200.1"), "/usr/bin/python3");
    let mut t = 1_700_000_000;
    let mut id = 0;
    let mut step = |eng: &mut Engine, e: Event| {
        id += 1;
        eng.evaluate(&e, id, &())
    };
    step(&mut eng, ev("h", t, curl.clone(), Body::FileCreate { path: "/tmp/payload".into() }));
    for i in 0..64 {
        t += 1;
        step(&mut eng, ev("h", t, py.clone(), Body::FileCreate { path: format!("/tmp/decoy{i}") }));
    }
    t += 1;
    let run = exec(
        "h",
        t,
        proc("302.1", Some("200.1"), "/bin/zsh"),
        proc("302.2", Some("200.1"), "/tmp/payload"),
        vec!["/tmp/payload".into()],
    );
    let alerts = step(&mut eng, run);
    assert!(alerts.iter().any(|a| a.rule == "download-then-execute"), "payload ran without an alert after 64 decoy writes");
}

fn bounded(name: &str, budget_mb: f64, f: impl FnOnce()) {
    let _g = MEM_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let before = live_mb();
    f();
    let grew = live_mb() - before;
    eprintln!("{name}: live heap grew {grew:.1} MiB");
    assert!(grew < budget_mb, "{name}: live heap grew {grew:.1} MiB, budget {budget_mb} MiB");
}

#[test]

fn sequence_state_is_bounded_across_many_hosts() {
    let rule = Rule::parse(&rule_yaml(
        "s",
        "s",
        "sequence:\n  within: 1m\n  steps:\n    - when: {kind: file_create}\n    - when: {kind: exec}\n",
    ))
    .unwrap();
    let mut eng = Engine::new(vec![rule]);
    let feed = |eng: &mut Engine, range: std::ops::Range<i64>| {
        for i in range {
            let e = ev(&format!("host-{i}"), 1_700_000_000 + i, proc("1.1", None, "/bin/sh"), Body::Exit { status: 0, signal: None });
            eng.evaluate(&e, i, &());
        }
    };
    feed(&mut eng, 0..450_000);
    bounded("partials after the process cache is full", 16.0, || feed(&mut eng, 450_000..750_000));
}

#[test]

fn threshold_state_is_bounded_across_many_groups() {
    let rule = Rule::parse(&rule_yaml(
        "t",
        "s",
        "threshold:\n  when: {kind: exec}\n  by: parent.key\n  count: 6\n  within: 60s\n  distinct: proc.name\n",
    ))
    .unwrap();
    let mut eng = Engine::new(vec![rule]);
    let feed = |eng: &mut Engine, range: std::ops::Range<i64>| {
        for i in range {
            let parent = format!("{i}.1");
            let e = exec(
                "h",
                1_700_000_000 + i,
                proc(&parent, None, "/bin/sh"),
                proc(&format!("{i}.2"), Some(&parent), "/usr/bin/id"),
                vec![],
            );
            eng.evaluate(&e, i, &());
        }
    };
    feed(&mut eng, 0..250_000);
    bounded("windows after the process cache is full", 32.0, || feed(&mut eng, 250_000..550_000));
}

#[test]

fn process_cache_is_bounded_in_bytes() {
    let mut eng = Engine::new(vec![]);
    let big = vec!["A".repeat(256 * 1024)];
    bounded("cache", 64.0, || {
        for i in 0..1000i64 {
            let e = exec(
                "h",
                1_700_000_000 + i,
                proc("1.1", None, "/bin/sh"),
                proc(&format!("{i}.7"), Some("1.1"), "/bin/x"),
                big.clone(),
            );
            eng.evaluate(&e, i, &());
        }
    });
}

#[test]

fn threshold_with_distinct_is_linear_in_events() {
    let run = |n: i64| {
        let rule = Rule::parse(&rule_yaml(
            "t",
            "s",
            "threshold:\n  when: {kind: exec}\n  by: host\n  count: 6\n  within: 1h\n  distinct: proc.name\n",
        ))
        .unwrap();
        let mut eng = Engine::new(vec![rule]);
        let t = Instant::now();
        for i in 0..n {
            let e =
                exec("h", 1_700_000_000, proc("1.1", None, "/bin/sh"), proc(&format!("{i}.2"), Some("1.1"), "/usr/bin/id"), vec![]);
            eng.evaluate(&e, i, &());
        }
        t.elapsed()
    };
    let small = run(4000);
    let large = run(16_000);
    let ratio = large.as_secs_f64() / small.as_secs_f64();
    eprintln!("4k events {small:?}, 16k events {large:?}, ratio {ratio:.1}");
    assert!(ratio < 8.0, "4x the events cost {ratio:.1}x the time");
}

#[test]

fn future_timestamp_cannot_pin_a_window() {
    let rule = Rule::parse(&rule_yaml(
        "t",
        "s",
        "threshold:\n  when: {kind: exec}\n  by: host\n  count: 6\n  within: 60s\n  distinct: proc.name\n",
    ))
    .unwrap();
    let mut eng = Engine::new(vec![rule]);
    let mut poison = exec("h", 0, proc("1.1", None, "/bin/sh"), proc("9.9", Some("1.1"), "/usr/bin/id"), vec![]);
    poison.time = DateTime::<Utc>::MAX_UTC;
    eng.evaluate(&poison, 0, &());
    let mut fired = vec![];
    for (i, name) in ["a", "b", "c", "d", "e", "f"].iter().enumerate() {
        let t = 1_700_000_000 + i as i64 * 7200;
        let e = exec("h", t, proc("1.1", None, "/bin/sh"), proc(&format!("{i}.2"), Some("1.1"), &format!("/bin/{name}")), vec![]);
        fired.extend(eng.evaluate(&e, i as i64 + 1, &()));
    }
    assert!(fired.is_empty(), "six tools two hours apart fired a 60s threshold: {:?}", fired[0].events);
}
