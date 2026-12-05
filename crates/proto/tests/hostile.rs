//! Arbitrary and mutated JSON into the wire types never panics, and whatever parses round-trips.

use std::panic::{AssertUnwindSafe, catch_unwind};

use nightjar_proto::{Action, ActionResult, Batch, Event, IngestReply};
use serde::Serialize;
use serde::de::DeserializeOwned;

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
}

const SEED_EVENT: &str = r#"{"host":"mac","seq":7,"time":"2026-12-18T10:00:01.5Z","actor":{"key":"10.3","pid":10,"ppid":1,"parent":"1.1","responsible":null,"path":"/bin/zsh","uid":501,"euid":501,"start_time":"2026-12-18T10:00:00Z","tty":"/dev/ttys001","signing":{"signing_id":"com.apple.zsh","team_id":null,"platform_binary":true,"cdhash":"ab","adhoc":false}},"kind":"exec","target":{"key":"10.4","pid":10,"ppid":1,"parent":"1.1","responsible":null,"path":"/usr/bin/curl","uid":501,"euid":501,"start_time":null,"tty":null,"signing":{"signing_id":null,"team_id":null,"platform_binary":false,"cdhash":null}},"args":["curl","-s"],"cwd":"/tmp","script":null}"#;

const ODD: &[&str] = &[
    "null",
    "true",
    "-1",
    "0",
    "-0",
    "1e400",
    "-1e-400",
    "18446744073709551616",
    "-9223372036854775809",
    "4294967296",
    "2147483648",
    "1.5",
    "\"\"",
    "\"\\u0000\"",
    "\"\\ud800\"",
    "\"\\udc00\\ud800\"",
    "\"😀\"",
    "[]",
    "{}",
    "[[[[[[]]]]]]",
    "\"+275760-09-13T00:00:00Z\"",
    "\"-262144-01-01T00:00:00Z\"",
    "\"2026-02-30T00:00:00Z\"",
    "\"2026-12-18T10:00:00+99:99\"",
    "\"2026-12-18T10:00:00.9999999999999999999Z\"",
    "\"exec\"",
    "\"other\"",
    "\"kill_process\"",
    "\"isolate_host\"",
    "\"outbound\"",
    "{\"kind\":\"other\"}",
];

const KEYS: &[&str] = &[
    "kind",
    "host",
    "seq",
    "time",
    "actor",
    "target",
    "child",
    "args",
    "detail",
    "name",
    "direction",
    "action",
    "id",
    "allow",
    "events",
];

fn mutate(rng: &mut Rng, v: &mut serde_json::Value, depth: usize) {
    use serde_json::Value as V;
    match v {
        V::Object(m) if !m.is_empty() && depth < 6 && rng.below(3) > 0 => {
            let k = m.keys().nth(rng.below(m.len())).cloned().unwrap();
            match rng.below(6) {
                0 => {
                    m.remove(&k);
                }
                1 => {
                    let key = rng.pick(KEYS).to_string();
                    m.insert(key, serde_json::from_str(rng.pick(ODD)).unwrap_or(V::Null));
                }
                _ => mutate(rng, m.get_mut(&k).unwrap(), depth + 1),
            }
        }
        V::Array(a) if !a.is_empty() && rng.below(2) == 0 => {
            let i = rng.below(a.len());
            mutate(rng, &mut a[i], depth + 1);
        }
        _ => {
            let raw = rng.pick(ODD);
            *v = serde_json::from_str(raw).unwrap_or_else(|_| V::String(raw.to_string()));
        }
    }
}

fn check<T: DeserializeOwned + Serialize + PartialEq + std::fmt::Debug>(text: &str) {
    let parsed = catch_unwind(AssertUnwindSafe(|| serde_json::from_str::<T>(text)));
    let Ok(parsed) = parsed else { panic!("deserializing {} panicked on {text}", std::any::type_name::<T>()) };
    if let Ok(v) = parsed {
        let wire = serde_json::to_string(&v).unwrap();
        let back: T = serde_json::from_str(&wire).unwrap_or_else(|e| panic!("re-reading {wire} failed: {e} (from {text})"));
        assert_eq!(back, v, "round trip changed {text}");
    }
}

fn check_all(text: &str) {
    check::<Event>(text);
    check::<Batch>(text);
    check::<Action>(text);
    check::<IngestReply>(text);
    check::<ActionResult>(text);
}

#[test]
fn mutated_events_never_panic_and_round_trip() {
    let seed: serde_json::Value = serde_json::from_str(SEED_EVENT).unwrap();
    let kinds = [
        "exec",
        "fork",
        "exit",
        "file_create",
        "file_rename",
        "signal",
        "process_access",
        "network",
        "other",
        "persistence",
        "auth",
        "privilege_change",
    ];
    let mut rng = Rng(0x5eed);
    for _ in 0..30_000 {
        let mut v = seed.clone();
        v["kind"] = serde_json::Value::String(rng.pick(&kinds).to_string());
        for _ in 0..1 + rng.below(4) {
            mutate(&mut rng, &mut v, 0);
        }
        let text = v.to_string();
        check_all(&text);
        let batch = format!(r#"{{"host":"h","session":"s","os":"macos","agent_version":"0","events":[{text},{SEED_EVENT}]}}"#);
        check_all(&batch);
    }
}

#[test]
fn byte_level_garbage_never_panics() {
    let mut rng = Rng(77);
    let seed = SEED_EVENT.as_bytes();
    for _ in 0..30_000 {
        let mut b = seed.to_vec();
        for _ in 0..1 + rng.below(6) {
            let at = rng.below(b.len());
            match rng.below(3) {
                0 => b[at] = rng.next() as u8,
                1 => b.insert(at, *rng.pick(b"{}[]\":,\\0e-.")),
                _ => {
                    b.remove(at);
                }
            }
        }
        if let Ok(text) = std::str::from_utf8(&b) {
            check_all(text);
        } else {
            let _ = serde_json::from_slice::<Event>(&b);
            let _ = serde_json::from_slice::<Batch>(&b);
        }
    }
}

#[test]
fn deep_nesting_and_huge_values_are_rejected_or_survive() {
    let deep = format!(r#"{{"kind":"other","name":"x","detail":{}1{}}}"#, "[".repeat(100_000), "]".repeat(100_000));
    let ev = SEED_EVENT.replacen(r#""kind":"exec""#, &deep[1..deep.len() - 1], 1);
    assert!(serde_json::from_str::<Event>(&ev).is_err(), "100k-deep detail must hit the recursion limit");

    let ok_depth = format!(r#""kind":"other","name":"x","detail":{}1{}"#, "[".repeat(100), "]".repeat(100));
    let ev = SEED_EVENT.replacen(r#""kind":"exec""#, &ok_depth, 1);
    check_all(&ev);

    let long = "\\u0000😀".repeat(200_000);
    let ev = SEED_EVENT.replace("/usr/bin/curl", &long);
    check_all(&ev);

    for n in ["18446744073709551615", "-1", "1.0", "1e3"] {
        check_all(&SEED_EVENT.replace(r#""seq":7"#, &format!(r#""seq":{n}"#)));
    }
}

#[test]
fn other_detail_with_awkward_numbers_round_trips() {
    for n in [
        "-0",
        "-0.0",
        "1e308",
        "5e-324",
        "18446744073709551615",
        "-9223372036854775808",
        "0.1",
        "1E2",
        "123456789012345678901234567890",
    ] {
        let ev = SEED_EVENT.replacen(r#""kind":"exec""#, &format!(r#""kind":"other","name":"x","detail":{{"n":{n}}}"#), 1);
        check_all(&ev);
    }
}
