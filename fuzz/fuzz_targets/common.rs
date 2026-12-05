#![allow(dead_code)]

use std::sync::OnceLock;

use chrono::{DateTime, Utc};
use libfuzzer_sys::arbitrary::{Result, Unstructured};
use nightjar_detect::{Engine, Rule};
use nightjar_proto::{Body, Direction, Event, ProcKey, Process, Signing};

pub fn rule_texts() -> &'static [String] {
    static T: OnceLock<Vec<String>> = OnceLock::new();
    T.get_or_init(|| {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../rules/macos");
        let mut v: Vec<String> = std::fs::read_dir(dir).unwrap().map(|e| std::fs::read_to_string(e.unwrap().path()).unwrap()).collect();
        v.sort();
        v.extend(EXTRA.iter().map(|s| s.to_string()));
        v
    })
}

const EXTRA: &[&str] = &[
    "id: fz-seq-proc\ntitle: t\ndescription: d\nseverity: low\ntactic: x\ntechniques: [T1]\nsummary: '{proc.name} {cmdline} {ancestors.args}'\nsequence:\n  scope: process\n  within: 5m\n  steps:\n    - when: {kind: exec}\n      capture: {p: path, a: args}\n    - when: {any: [{path: $p}, {argpaths: $p}, {args|contains: $a}]}\n",
    "id: fz-thr\ntitle: t\ndescription: d\nseverity: low\ntactic: x\ntechniques: [T1]\nsummary: '{parent.key}'\nthreshold:\n  when: {not: {kind: fork}}\n  by: parent.key\n  count: 3\n  within: 60s\n  distinct: proc.name\n",
    "id: fz-thr-nodistinct\ntitle: t\ndescription: d\nseverity: low\ntactic: x\ntechniques: [T1]\nsummary: '{host'\nthreshold:\n  when: {kind: [file_create, file_write, file_rename]}\n  by: actor.key\n  count: 4\n  within: 1h\n",
    "id: fz-glob\ntitle: t\ndescription: d\nseverity: low\ntactic: x\ntechniques: [T1]\nsummary: '{detail.a.b}{remote_ip}:{remote_port}'\nwhen:\n  any:\n    - path|glob: ['/**/*.plist', '?']\n    - ancestors.cmdline|re: '(?i)(curl|wget).*\\|\\s*sh'\n    - detail.a.b|exists: true\n    - remote_port|gt: 1000\n",
];

pub fn engine() -> Engine {
    Engine::new(rule_texts().iter().map(|t| Rule::parse(t).unwrap()).collect())
}

pub fn text(u: &mut Unstructured) -> Result<String> {
    Ok(match u.int_in_range(0..=5u8)? {
        0 => u.choose(&["/bin/sh", "/usr/bin/curl", "/tmp/x", "/private/tmp/x", "osascript", "python3", "", "/"])?.to_string(),
        1 => {
            let s: String = u.arbitrary()?;
            s.repeat(u.int_in_range(1..=2000usize)?)
        }
        _ => u.arbitrary()?,
    })
}

pub fn process(u: &mut Unstructured, pids: u8) -> Result<Process> {
    let pid = u.int_in_range(0..=pids)? as i32;
    let ver = u.int_in_range(0..=3u64)?;
    let parent = match u.int_in_range(0..=3u8)? {
        0 => None,
        1 => Some(ProcKey::new(pid, ver)),
        2 => Some(ProcKey(u.arbitrary()?)),
        _ => Some(ProcKey::new(u.int_in_range(0..=pids)? as i32, u.int_in_range(0..=3u64)?)),
    };
    let key = if u.ratio(1, 16)? { ProcKey(u.arbitrary()?) } else { ProcKey::new(pid, ver) };
    Ok(Process {
        key,
        pid,
        ppid: u.arbitrary()?,
        parent,
        responsible: None,
        path: text(u)?,
        uid: u.arbitrary()?,
        euid: u.arbitrary()?,
        start_time: None,
        tty: None,
        signing: Signing {
            signing_id: u.arbitrary()?,
            team_id: u.arbitrary()?,
            platform_binary: u.arbitrary()?,
            cdhash: u.arbitrary()?,
            adhoc: u.arbitrary()?,
        },
    })
}

pub fn time(u: &mut Unstructured, base: i64) -> Result<DateTime<Utc>> {
    Ok(match u.int_in_range(0..=15u8)? {
        0 => DateTime::<Utc>::MIN_UTC,
        1 => DateTime::<Utc>::MAX_UTC,
        2 => DateTime::from_timestamp(u.int_in_range(-8_000_000_000_000i64..=8_000_000_000_000)?, 0).unwrap(),
        _ => DateTime::from_timestamp(base + u.int_in_range(-120..=3600i64)?, 0).unwrap(),
    })
}

pub fn body(u: &mut Unstructured, pids: u8) -> Result<Body> {
    Ok(match u.int_in_range(0..=14u8)? {
        0 | 1 => Body::Exec {
            target: process(u, pids)?,
            args: (0..u.int_in_range(0..=8usize)?).map(|_| text(u)).collect::<Result<_>>()?,
            cwd: if u.arbitrary()? { Some(text(u)?) } else { None },
            script: if u.arbitrary()? { Some(text(u)?) } else { None },
        },
        2 => Body::Fork { child: process(u, pids)? },
        3 => Body::Exit { status: u.arbitrary()?, signal: u.arbitrary()? },
        4 => Body::FileCreate { path: text(u)? },
        5 => Body::FileWrite { path: text(u)? },
        6 => Body::FileRename { from: text(u)?, to: text(u)? },
        7 => Body::FileDelete { path: text(u)? },
        8 => Body::Signal { target: process(u, pids)?, signal: u.arbitrary()? },
        9 => Body::ProcessAccess { target: process(u, pids)?, access: text(u)? },
        10 => Body::Persistence { mechanism: text(u)?, item: text(u)?, program: if u.arbitrary()? { Some(text(u)?) } else { None } },
        11 => Body::Auth { method: text(u)?, user: u.arbitrary()?, success: u.arbitrary()? },
        12 => Body::Network {
            protocol: text(u)?,
            local: text(u)?,
            remote: text(u)?,
            direction: *u.choose(&[Direction::Outbound, Direction::Inbound, Direction::Listen])?,
        },
        13 => {
            let raw: String = u.arbitrary()?;
            Body::Other { name: text(u)?, detail: serde_json::from_str(&raw).unwrap_or(serde_json::json!({"a": {"b": raw}})) }
        }
        _ => Body::RemoteThread { target: process(u, pids)? },
    })
}

pub fn event(u: &mut Unstructured, base: i64) -> Result<Event> {
    Ok(Event {
        host: u.choose(&["mac", "h2", "", "😀"])?.to_string(),
        seq: u.arbitrary()?,
        time: time(u, base)?,
        actor: process(u, 6)?,
        body: body(u, 6)?,
    })
}
