//! Lints the rule pack, runs rule regression fixtures and writes the rule catalogue.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context, Result, anyhow, bail};
use chrono::{DateTime, Utc};
use nightjar_detect::{Engine, Lineage, Logic, ProcInfo, Rule};
use nightjar_proto::{Body, Direction, Event, ProcKey, Process, Signing};
use serde::Deserialize;
use serde_yaml::Value as Y;

const TACTICS: [&str; 14] = [
    "reconnaissance",
    "resource_development",
    "initial_access",
    "execution",
    "persistence",
    "privilege_escalation",
    "defense_evasion",
    "credential_access",
    "discovery",
    "lateral_movement",
    "collection",
    "command_and_control",
    "exfiltration",
    "impact",
];

const USAGE: &str = "usage:
  nightjar-rules lint <rules dir> [--fixtures <dir>] [--strict]
  nightjar-rules test <rules dir> <fixtures dir> [--verbose]
  nightjar-rules docs <rules dir> [--out <file>]";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let res = match args.first().map(String::as_str) {
        Some("lint") => lint(&args[1..]),
        Some("test") => test(&args[1..]),
        Some("docs") => docs(&args[1..]),
        _ => {
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    match res {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(e) => {
            eprintln!("error: {e:#}");
            ExitCode::from(2)
        }
    }
}

struct Opts {
    pos: Vec<String>,
    flags: HashMap<String, Option<String>>,
}

fn opts(args: &[String], valued: &[&str]) -> Result<Opts> {
    let mut o = Opts { pos: vec![], flags: HashMap::new() };
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if let Some(name) = a.strip_prefix("--") {
            let v =
                if valued.contains(&name) { Some(it.next().ok_or_else(|| anyhow!("--{name} needs a value"))?.clone()) } else { None };
            o.flags.insert(name.to_string(), v);
        } else {
            o.pos.push(a.clone());
        }
    }
    Ok(o)
}

struct RuleFile {
    path: PathBuf,
    text: String,
    rule: Rule,
}

fn yaml_files(dir: &Path) -> Result<Vec<PathBuf>> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(dir).with_context(|| format!("reading {}", dir.display()))? {
        let p = e?.path();
        if p.is_dir() {
            out.extend(yaml_files(&p)?);
        } else if p.extension().is_some_and(|x| x == "yml" || x == "yaml") {
            out.push(p);
        }
    }
    out.sort();
    Ok(out)
}

fn load_rules(dir: &Path) -> (Vec<RuleFile>, Vec<String>) {
    let mut ok = Vec::new();
    let mut errs = Vec::new();
    let files = match yaml_files(dir) {
        Ok(f) => f,
        Err(e) => return (ok, vec![format!("{e:#}")]),
    };
    for path in files {
        let text = match std::fs::read_to_string(&path) {
            Ok(t) => t,
            Err(e) => {
                errs.push(format!("{}: {e}", path.display()));
                continue;
            }
        };
        match Rule::parse(&text) {
            Ok(rule) => ok.push(RuleFile { path, text, rule }),
            Err(e) => errs.push(format!("{}: {e:#}", path.display())),
        }
    }
    (ok, errs)
}

fn stem(p: &Path) -> String {
    p.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default()
}

fn technique_ok(t: &str) -> bool {
    let b = t.as_bytes();
    let digits = |s: &[u8]| s.iter().all(u8::is_ascii_digit);
    match b.len() {
        5 => b[0] == b'T' && digits(&b[1..]),
        9 => b[0] == b'T' && digits(&b[1..5]) && b[5] == b'.' && digits(&b[6..]),
        _ => false,
    }
}

fn bad_punctuation(s: &str) -> Option<char> {
    s.chars().find(|c| matches!(c, '\u{2013}' | '\u{2014}' | '\u{2192}' | '\u{21D2}' | '\u{2026}'))
}

fn lint(args: &[String]) -> Result<bool> {
    let o = opts(args, &["fixtures"])?;
    let [dir] = o.pos.as_slice() else { bail!("{USAGE}") };
    let dir = Path::new(dir);
    let fixtures = o.flags.get("fixtures").cloned().flatten().map(PathBuf::from).unwrap_or_else(|| PathBuf::from("fixtures/rules"));
    let strict = o.flags.contains_key("strict");

    let (rules, mut errors) = load_rules(dir);
    let mut warnings = Vec::new();
    let mut seen = HashMap::new();
    for rf in &rules {
        let r = &rf.rule;
        let at = rf.path.display();
        if let Some(prev) = seen.insert(r.id.clone(), rf.path.clone()) {
            errors.push(format!("{at}: id {} already used by {}", r.id, prev.display()));
        }
        if stem(&rf.path) != r.id {
            let msg = format!("{at}: file name does not match id {}", r.id);
            if strict { errors.push(msg) } else { warnings.push(msg) }
        }
        if r.techniques.is_empty() {
            errors.push(format!("{at}: no techniques"));
        }
        for t in &r.techniques {
            if !technique_ok(t) {
                errors.push(format!("{at}: technique {t} is not T1234 or T1234.001"));
            }
        }
        if !TACTICS.contains(&r.tactic.as_str()) {
            errors.push(format!("{at}: tactic {} is not an ATT&CK tactic in snake_case", r.tactic));
        }
        if r.description.trim().is_empty() || r.false_positives.is_empty() || r.summary.trim().is_empty() {
            errors.push(format!("{at}: needs a description, a summary and at least one false positive"));
        }
        for (what, text) in [("title", &r.title), ("description", &r.description), ("summary", &r.summary)] {
            if let Some(c) = bad_punctuation(text) {
                errors.push(format!("{at}: {what} contains {c:?}"));
            }
        }
        for fp in &r.false_positives {
            if let Some(c) = bad_punctuation(fp) {
                errors.push(format!("{at}: false positive contains {c:?}"));
            }
        }
    }

    let ids: HashSet<&str> = rules.iter().map(|r| r.rule.id.as_str()).collect();
    match yaml_files(&fixtures) {
        Ok(files) => {
            let have: HashSet<String> = files.iter().map(|p| stem(p)).collect();
            for id in &ids {
                if !have.contains(*id) {
                    errors.push(format!("rule {id} has no fixture in {}", fixtures.display()));
                }
            }
            for f in &files {
                let id = stem(f);
                if !ids.contains(id.as_str()) {
                    errors.push(format!("{}: no rule with id {id}", f.display()));
                    continue;
                }
                match read_fixture(f) {
                    Ok(fx) => {
                        if fx.should_fire.is_empty() || fx.should_not_fire.is_empty() {
                            errors.push(format!("{}: needs at least one should_fire and one should_not_fire case", f.display()));
                        }
                    }
                    Err(e) => errors.push(format!("{}: {e:#}", f.display())),
                }
            }
        }
        Err(e) => errors.push(format!("{e:#}")),
    }

    for w in &warnings {
        println!("warn  {w}");
    }
    for e in &errors {
        println!("error {e}");
    }
    println!("{} rules, {} errors, {} warnings", rules.len(), errors.len(), warnings.len());
    Ok(errors.is_empty())
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Fixture {
    #[serde(default)]
    should_fire: Vec<Case>,
    #[serde(default)]
    should_not_fire: Vec<Case>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Case {
    name: String,
    #[serde(default)]
    procs: BTreeMap<String, ProcSpec>,
    events: Vec<Step>,
    /// Text every alert summary for this case must contain.
    summary: Option<String>,
    /// Exact number of alerts expected, for rules that must fire once and only once.
    alerts: Option<usize>,
    /// Clock advance per event (default 1s); "0s" packs a burst into one instant.
    tick: Option<String>,
}

#[derive(Debug, Deserialize, Clone, Default)]
#[serde(deny_unknown_fields)]
struct ProcSpec {
    path: Option<String>,
    cmd: Option<String>,
    #[serde(default)]
    args: Vec<String>,
    parent: Option<String>,
    sign: Option<Sign>,
    id: Option<String>,
    team: Option<String>,
    uid: Option<u32>,
}

#[derive(Debug, Deserialize, Clone, Copy, PartialEq)]
#[serde(rename_all = "lowercase")]
enum Sign {
    Apple,
    Signed,
    Adhoc,
    Unsigned,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum ExecArg {
    Cmd(String),
    Full(Box<ExecSpec>),
}

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct ExecSpec {
    cmd: Option<String>,
    #[serde(default)]
    args: Vec<String>,
    path: Option<String>,
    by: Option<String>,
    #[serde(rename = "in")]
    within: Option<String>,
    #[serde(rename = "as")]
    alias: Option<String>,
    cwd: Option<String>,
    script: Option<String>,
    sign: Option<Sign>,
    id: Option<String>,
    team: Option<String>,
    uid: Option<u32>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum FileArg {
    Path(String),
    Full { path: String, by: Option<String> },
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RenameSpec {
    from: String,
    to: String,
    by: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct TargetSpec {
    target: String,
    by: Option<String>,
    signal: Option<i32>,
    access: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistSpec {
    mechanism: String,
    item: String,
    program: Option<String>,
    by: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AuthSpec {
    method: String,
    user: Option<String>,
    success: bool,
    by: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PrivSpec {
    #[serde(default = "sudo")]
    method: String,
    from: Option<String>,
    to: Option<String>,
    success: bool,
    by: Option<String>,
}

fn sudo() -> String {
    "sudo".into()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct NetSpec {
    remote: String,
    #[serde(default = "local_addr")]
    local: String,
    #[serde(default = "tcp")]
    protocol: String,
    #[serde(default = "outbound")]
    direction: Direction,
    by: Option<String>,
}

fn local_addr() -> String {
    "192.168.1.20:52000".into()
}
fn tcp() -> String {
    "tcp".into()
}
fn outbound() -> Direction {
    Direction::Outbound
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct OtherSpec {
    name: String,
    #[serde(default)]
    detail: serde_json::Value,
    by: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ExitSpec {
    #[serde(default)]
    status: i32,
    by: Option<String>,
}

#[derive(Debug)]
enum Step {
    Exec(ExecArg),
    Create(FileArg),
    Write(FileArg),
    Delete(FileArg),
    Rename(RenameSpec),
    Signal(TargetSpec),
    Access(TargetSpec),
    RemoteThread(TargetSpec),
    Persistence(PersistSpec),
    Auth(AuthSpec),
    PrivilegeChange(PrivSpec),
    Network(NetSpec),
    Other(OtherSpec),
    Exit(ExitSpec),
    Wait(String),
}

/// serde_yaml 0.9 wants `!tag` syntax for enums, so events are read as one-key maps by hand.
impl<'de> Deserialize<'de> for Step {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        use serde::de::Error;
        fn val<T: serde::de::DeserializeOwned, E: Error>(v: Y) -> Result<T, E> {
            serde_yaml::from_value(v).map_err(E::custom)
        }
        let m = serde_yaml::Mapping::deserialize(d)?;
        let mut it = m.into_iter();
        let (Some((k, v)), None) = (it.next(), it.next()) else {
            return Err(D::Error::custom("each event is a map with exactly one key"));
        };
        Ok(match k.as_str().unwrap_or("") {
            "exec" => Step::Exec(val(v)?),
            "create" => Step::Create(val(v)?),
            "write" => Step::Write(val(v)?),
            "delete" => Step::Delete(val(v)?),
            "rename" => Step::Rename(val(v)?),
            "signal" => Step::Signal(val(v)?),
            "access" => Step::Access(val(v)?),
            "remote_thread" => Step::RemoteThread(val(v)?),
            "persistence" => Step::Persistence(val(v)?),
            "auth" => Step::Auth(val(v)?),
            "privilege_change" => Step::PrivilegeChange(val(v)?),
            "network" => Step::Network(val(v)?),
            "other" => Step::Other(val(v)?),
            "exit" => Step::Exit(val(v)?),
            "wait" => Step::Wait(val(v)?),
            other => return Err(D::Error::custom(format!("unknown event kind {other:?}"))),
        })
    }
}

fn read_fixture(path: &Path) -> Result<Fixture> {
    let text = std::fs::read_to_string(path)?;
    let mut raw: Y = serde_yaml::from_str(&text)?;
    expand_repeats(&mut raw)?;
    Ok(serde_yaml::from_value(raw)?)
}

/// `- repeat: {times: n, events: [...]}` unrolls in place, with `{i}` replaced by 0..n.
fn expand_repeats(v: &mut Y) -> Result<()> {
    match v {
        Y::Mapping(m) => {
            for (k, val) in m.iter_mut() {
                if k.as_str() == Some("events") {
                    if let Y::Sequence(list) = val {
                        let mut out = Vec::new();
                        for item in list.drain(..) {
                            match item.get("repeat") {
                                Some(r) => {
                                    let times = r.get("times").and_then(Y::as_u64).ok_or_else(|| anyhow!("repeat needs times"))?;
                                    let body =
                                        r.get("events").and_then(Y::as_sequence).ok_or_else(|| anyhow!("repeat needs events"))?;
                                    for i in 0..times {
                                        for e in body {
                                            out.push(subst(e, &i.to_string()));
                                        }
                                    }
                                }
                                None => out.push(item),
                            }
                        }
                        *list = out;
                    }
                } else {
                    expand_repeats(val)?;
                }
            }
        }
        Y::Sequence(s) => {
            for x in s {
                expand_repeats(x)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn subst(v: &Y, i: &str) -> Y {
    match v {
        Y::String(s) => Y::String(s.replace("{i}", i)),
        Y::Sequence(s) => Y::Sequence(s.iter().map(|x| subst(x, i)).collect()),
        Y::Mapping(m) => Y::Mapping(m.iter().map(|(k, x)| (k.clone(), subst(x, i))).collect()),
        other => other.clone(),
    }
}

/// Splits like a POSIX shell for the common cases: whitespace, single quotes and double quotes.
fn split(cmd: &str) -> Result<Vec<String>> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut have = false;
    let mut it = cmd.chars();
    while let Some(c) = it.next() {
        match c {
            '\'' => {
                have = true;
                loop {
                    match it.next() {
                        Some('\'') => break,
                        Some(x) => cur.push(x),
                        None => bail!("unclosed ' in {cmd}"),
                    }
                }
            }
            '"' => {
                have = true;
                loop {
                    match it.next() {
                        Some('"') => break,
                        Some('\\') => match it.next() {
                            Some(x @ ('"' | '\\' | '$' | '`')) => cur.push(x),
                            Some(x) => {
                                cur.push('\\');
                                cur.push(x);
                            }
                            None => bail!("trailing backslash in {cmd}"),
                        },
                        Some(x) => cur.push(x),
                        None => bail!("unclosed \" in {cmd}"),
                    }
                }
            }
            '\\' => {
                have = true;
                if let Some(x) = it.next() {
                    cur.push(x);
                }
            }
            c if c.is_whitespace() => {
                if have {
                    out.push(std::mem::take(&mut cur));
                    have = false;
                }
            }
            c => {
                have = true;
                cur.push(c);
            }
        }
    }
    if have {
        out.push(cur);
    }
    Ok(out)
}

fn tool_path(name: &str) -> String {
    if name.starts_with('/') {
        return name.to_string();
    }
    let dir = match name {
        "sh" | "bash" | "zsh" | "dash" | "ksh" | "csh" | "tcsh" | "ls" | "chmod" | "cp" | "cat" | "ps" | "kill" | "mv" | "rm"
        | "mkdir" | "ln" | "echo" | "launchctl" | "dd" | "date" | "pwd" | "hostname" | "sleep" | "df" => "/bin",
        "pfctl" | "kextload" | "kextunload" | "mount" | "ping" | "ifconfig" | "md5" => "/sbin",
        "sysadminctl" | "kextstat" | "kextutil" | "chown" | "networksetup" | "dseditgroup" | "systemsetup" | "spctl"
        | "screencapture" | "scutil" | "sysctl" | "lsof" | "netstat" | "system_profiler" | "softwareupdate" | "diskutil" | "arp"
        | "cron" => "/usr/sbin",
        "node" | "wget" | "socat" | "ncat" | "7z" | "7zz" | "fd" => "/opt/homebrew/bin",
        "socketfilterfw" => "/usr/libexec/ApplicationFirewall",
        "PlistBuddy" => "/usr/libexec",
        _ => "/usr/bin",
    };
    format!("{dir}/{name}")
}

fn basename(p: &str) -> &str {
    p.rsplit('/').next().unwrap_or(p)
}

fn signing(path: &str, sign: Option<Sign>, id: Option<&str>, team: Option<&str>) -> Signing {
    let name = basename(path);
    let apple = ["/usr/", "/bin/", "/sbin/", "/System/", "/Library/Apple/"].iter().any(|p| path.starts_with(p))
        && !path.starts_with("/usr/local/");
    let sign = sign.unwrap_or(if apple { Sign::Apple } else { Sign::Signed });
    let id = |default: String| Some(id.map(str::to_string).unwrap_or(default));
    match sign {
        Sign::Apple => Signing {
            signing_id: id(format!("com.apple.{name}")),
            team_id: None,
            platform_binary: true,
            cdhash: Some("aa".into()),
            adhoc: false,
        },
        Sign::Signed => Signing {
            signing_id: id(format!("com.vendor.{}", name.to_lowercase().replace(' ', "-"))),
            team_id: Some(team.unwrap_or("VENDOR1234").to_string()),
            platform_binary: false,
            cdhash: Some("bb".into()),
            adhoc: false,
        },
        Sign::Adhoc => {
            Signing { signing_id: id(name.to_string()), team_id: None, platform_binary: false, cdhash: Some("cc".into()), adhoc: true }
        }
        Sign::Unsigned => Signing::default(),
    }
}

struct Table(HashMap<String, ProcInfo>);

impl Lineage for Table {
    fn lookup(&self, _: &str, key: &str) -> Option<ProcInfo> {
        self.0.get(key).cloned()
    }
}

struct World {
    procs: HashMap<String, Process>,
    table: Table,
    last: Option<String>,
    next_pid: i32,
    t: i64,
    tick: i64,
    seq: i64,
}

const HOME_CWD: &str = "/Users/alice";

impl World {
    fn new(specs: &BTreeMap<String, ProcSpec>) -> Result<Self> {
        let mut w = World {
            procs: HashMap::new(),
            table: Table(HashMap::new()),
            last: None,
            next_pid: 1000,
            t: 1_766_000_000,
            tick: 1,
            seq: 0,
        };
        let mut all: BTreeMap<String, ProcSpec> = BTreeMap::new();
        all.insert("launchd".into(), ProcSpec { path: Some("/sbin/launchd".into()), ..Default::default() });
        all.insert(
            "terminal".into(),
            ProcSpec {
                path: Some("/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal".into()),
                parent: Some("launchd".into()),
                ..Default::default()
            },
        );
        all.insert(
            "shell".into(),
            ProcSpec {
                path: Some("/bin/zsh".into()),
                cmd: Some("-zsh".into()),
                parent: Some("terminal".into()),
                ..Default::default()
            },
        );
        for (k, v) in specs {
            all.insert(k.clone(), v.clone());
        }
        let names: Vec<String> = all.keys().cloned().collect();
        for n in names {
            w.declare(&n, &all, 0)?;
        }
        Ok(w)
    }

    fn declare(&mut self, name: &str, all: &BTreeMap<String, ProcSpec>, depth: usize) -> Result<Process> {
        if let Some(p) = self.procs.get(name) {
            return Ok(p.clone());
        }
        if depth > 16 {
            bail!("process {name} has a parent cycle");
        }
        let spec = all.get(name).ok_or_else(|| anyhow!("unknown process {name}"))?;
        let parent_name = spec.parent.clone().or_else(|| (name != "launchd").then(|| "launchd".to_string()));
        let parent = match parent_name {
            Some(pn) => Some(self.declare(&pn, all, depth + 1)?),
            None => None,
        };
        let mut args = spec.args.clone();
        if let Some(c) = &spec.cmd {
            args = split(c)?;
        }
        let path = spec
            .path
            .clone()
            .or_else(|| args.first().map(|a| tool_path(a)))
            .ok_or_else(|| anyhow!("process {name} needs a path or cmd"))?;
        if args.is_empty() {
            args.push(basename(&path).to_string());
        }
        let pid = if name == "launchd" { 1 } else { self.alloc_pid() };
        let mut p = self.process(pid, 1, &path, parent.as_ref(), spec.sign, spec.id.as_deref(), spec.team.as_deref(), spec.uid);
        if name == "launchd" {
            p.uid = 0;
            p.euid = 0;
        }
        self.table.0.insert(p.key.0.clone(), ProcInfo::from_process(&p, args));
        self.procs.insert(name.to_string(), p.clone());
        Ok(p)
    }

    fn alloc_pid(&mut self) -> i32 {
        self.next_pid += 1;
        self.next_pid
    }

    #[allow(clippy::too_many_arguments)]
    fn process(
        &self,
        pid: i32,
        ver: u64,
        path: &str,
        parent: Option<&Process>,
        sign: Option<Sign>,
        id: Option<&str>,
        team: Option<&str>,
        uid: Option<u32>,
    ) -> Process {
        let uid = uid.or(parent.map(|p| p.uid)).unwrap_or(501);
        Process {
            key: ProcKey::new(pid, ver),
            pid,
            ppid: parent.map(|p| p.pid).unwrap_or(0),
            parent: parent.map(|p| p.key.clone()),
            responsible: None,
            path: path.to_string(),
            uid,
            euid: uid,
            start_time: None,
            tty: None,
            signing: signing(path, sign, id, team),
        }
    }

    fn get(&self, name: &str) -> Result<Process> {
        self.procs.get(name).cloned().ok_or_else(|| anyhow!("unknown process {name}"))
    }

    fn actor(&self, by: Option<&String>) -> Result<Process> {
        match by {
            Some(n) => self.get(n),
            None => self.get(self.last.as_deref().ok_or_else(|| anyhow!("no process has run yet; give `by`"))?),
        }
    }

    fn target(&mut self, t: &str) -> Result<Process> {
        if let Some(p) = self.procs.get(t) {
            return Ok(p.clone());
        }
        if !t.starts_with('/') {
            bail!("target {t} is neither a known process nor an absolute path");
        }
        let pid = self.alloc_pid();
        let launchd = self.get("launchd")?;
        Ok(self.process(pid, 1, t, Some(&launchd), None, None, None, None))
    }

    fn event(&mut self, actor: Process, body: Body) -> Event {
        self.t += self.tick;
        self.seq += 1;
        Event {
            host: "fixture-mac".into(),
            seq: self.seq as u64,
            time: DateTime::<Utc>::from_timestamp(self.t, 0).unwrap(),
            actor,
            body,
        }
    }

    fn step(&mut self, s: Step) -> Result<Vec<Event>> {
        let ev = match s {
            Step::Wait(d) => {
                self.t += nightjar_detect::rule::duration(&d)?.as_secs() as i64;
                return Ok(vec![]);
            }
            Step::Exec(arg) => return self.exec(arg),
            Step::Create(f) => self.file(f, |path| Body::FileCreate { path })?,
            Step::Write(f) => self.file(f, |path| Body::FileWrite { path })?,
            Step::Delete(f) => self.file(f, |path| Body::FileDelete { path })?,
            Step::Rename(r) => {
                let a = self.actor(r.by.as_ref())?;
                self.event(a, Body::FileRename { from: r.from, to: r.to })
            }
            Step::Signal(t) => {
                let a = self.actor(t.by.as_ref())?;
                let target = self.target(&t.target)?;
                self.event(a, Body::Signal { target, signal: t.signal.unwrap_or(15) })
            }
            Step::Access(t) => {
                let a = self.actor(t.by.as_ref())?;
                let target = self.target(&t.target)?;
                self.event(a, Body::ProcessAccess { target, access: t.access.unwrap_or_else(|| "task_for_pid".into()) })
            }
            Step::RemoteThread(t) => {
                let a = self.actor(t.by.as_ref())?;
                let target = self.target(&t.target)?;
                self.event(a, Body::RemoteThread { target })
            }
            Step::Persistence(p) => {
                let a = self.actor(p.by.as_ref())?;
                self.event(a, Body::Persistence { mechanism: p.mechanism, item: p.item, program: p.program })
            }
            Step::Auth(x) => {
                let a = self.actor(x.by.as_ref())?;
                self.event(a, Body::Auth { method: x.method, user: x.user, success: x.success })
            }
            Step::PrivilegeChange(x) => {
                let a = self.actor(x.by.as_ref())?;
                self.event(a, Body::PrivilegeChange { method: x.method, from_user: x.from, to_user: x.to, success: x.success })
            }
            Step::Network(n) => {
                let a = self.actor(n.by.as_ref())?;
                self.event(a, Body::Network { protocol: n.protocol, local: n.local, remote: n.remote, direction: n.direction })
            }
            Step::Other(o) => {
                let a = self.actor(o.by.as_ref())?;
                self.event(a, Body::Other { name: o.name, detail: o.detail })
            }
            Step::Exit(x) => {
                let a = self.actor(x.by.as_ref())?;
                self.event(a, Body::Exit { status: x.status, signal: None })
            }
        };
        Ok(vec![ev])
    }

    fn file(&mut self, f: FileArg, body: impl FnOnce(String) -> Body) -> Result<Event> {
        let (path, by) = match f {
            FileArg::Path(p) => (p, None),
            FileArg::Full { path, by } => (path, by),
        };
        let a = self.actor(by.as_ref())?;
        Ok(self.event(a, body(path)))
    }

    fn exec(&mut self, arg: ExecArg) -> Result<Vec<Event>> {
        let spec = match arg {
            ExecArg::Cmd(c) => ExecSpec { cmd: Some(c), ..Default::default() },
            ExecArg::Full(s) => *s,
        };
        let mut args = spec.args.clone();
        if let Some(c) = &spec.cmd {
            args = split(c)?;
        }
        let path =
            spec.path.clone().or_else(|| args.first().map(|a| tool_path(a))).ok_or_else(|| anyhow!("exec needs cmd, args or path"))?;
        if args.is_empty() {
            args.push(basename(&path).to_string());
        }
        let cwd = Some(spec.cwd.clone().unwrap_or_else(|| HOME_CWD.to_string()));
        let mut out = Vec::new();
        let (actor, parent, pid, ver) = match &spec.within {
            Some(n) => {
                let me = self.get(n)?;
                let parent = me.parent.as_ref().and_then(|k| self.procs.values().find(|p| &p.key == k).cloned());
                let ver = me.key.0.split('.').nth(1).and_then(|v| v.parse::<u64>().ok()).unwrap_or(1) + 1;
                (me.clone(), parent, me.pid, ver)
            }
            None => {
                let parent = self.get(spec.by.as_deref().unwrap_or("shell"))?;
                let pid = self.alloc_pid();
                let child = Process {
                    signing: parent.signing.clone(),
                    ..self.process(pid, 1, &parent.path, Some(&parent), None, None, None, Some(parent.uid))
                };
                out.push(self.event(parent.clone(), Body::Fork { child: child.clone() }));
                (child, Some(parent), pid, 2)
            }
        };
        let mut img = self.process(pid, ver, &path, parent.as_ref(), spec.sign, spec.id.as_deref(), spec.team.as_deref(), spec.uid);
        if spec.within.is_some() {
            img.parent = actor.parent.clone();
            img.ppid = actor.ppid;
        }
        out.push(self.event(actor, Body::Exec { target: img.clone(), args, cwd, script: spec.script.clone() }));
        let alias = spec.alias.clone().unwrap_or_else(|| basename(&path).to_string());
        if let Some(n) = &spec.within {
            self.procs.insert(n.clone(), img.clone());
        }
        self.procs.insert(alias.clone(), img);
        self.last = Some(alias);
        Ok(out)
    }
}

struct Outcome {
    alerts: Vec<nightjar_detect::Alert>,
}

fn run_case(rule_text: &str, case: Case) -> Result<(Outcome, Option<String>, Option<usize>)> {
    let rule = Rule::parse(rule_text)?;
    let mut eng = Engine::new(vec![rule]);
    let mut world = World::new(&case.procs)?;
    if let Some(t) = &case.tick {
        world.tick = nightjar_detect::rule::duration(t)?.as_secs() as i64;
    }
    let mut alerts = Vec::new();
    for (i, s) in case.events.into_iter().enumerate() {
        for ev in world.step(s).with_context(|| format!("event {}", i + 1))? {
            let id = world.seq;
            alerts.extend(eng.evaluate(&ev, id, &world.table));
        }
    }
    Ok((Outcome { alerts }, case.summary, case.alerts))
}

fn test(args: &[String]) -> Result<bool> {
    let o = opts(args, &[])?;
    let [rules_dir, fixtures_dir] = o.pos.as_slice() else { bail!("{USAGE}") };
    let verbose = o.flags.contains_key("verbose");
    let (rules, errs) = load_rules(Path::new(rules_dir));
    if !errs.is_empty() {
        for e in &errs {
            println!("error {e}");
        }
        return Ok(false);
    }
    let by_id: HashMap<&str, &RuleFile> = rules.iter().map(|r| (r.rule.id.as_str(), r)).collect();
    let (mut pass, mut fail) = (0, 0);
    let mut covered = HashSet::new();
    for f in yaml_files(Path::new(fixtures_dir))? {
        let id = stem(&f);
        let Some(rf) = by_id.get(id.as_str()) else {
            println!("FAIL {id}: fixture has no matching rule");
            fail += 1;
            continue;
        };
        covered.insert(id.clone());
        let fx = match read_fixture(&f) {
            Ok(fx) => fx,
            Err(e) => {
                println!("FAIL {id}: {e:#}");
                fail += 1;
                continue;
            }
        };
        for (want, cases) in [(true, fx.should_fire), (false, fx.should_not_fire)] {
            for case in cases {
                let label = format!("{id} [{}] {}", if want { "fire" } else { "quiet" }, case.name);
                let verdict = match run_case(&rf.text, case) {
                    Err(e) => Err(format!("{e:#}")),
                    Ok((out, summary, count)) => {
                        let n = out.alerts.len();
                        if want && n == 0 {
                            Err("expected an alert, got none".into())
                        } else if !want && n > 0 {
                            Err(format!("expected no alert, got: {}", out.alerts[0].summary))
                        } else if let Some(c) = count.filter(|c| *c != n) {
                            Err(format!("expected {c} alerts, got {n}"))
                        } else if let Some(s) = summary.filter(|s| !out.alerts.iter().all(|a| a.summary.contains(s.as_str()))) {
                            Err(format!(
                                "summary {:?} does not contain {s:?}",
                                out.alerts.first().map(|a| a.summary.as_str()).unwrap_or("")
                            ))
                        } else {
                            Ok(out.alerts.first().map(|a| a.summary.clone()))
                        }
                    }
                };
                match verdict {
                    Ok(s) => {
                        pass += 1;
                        match (verbose, s) {
                            (true, Some(s)) => println!("PASS {label}\n       {s}"),
                            _ => println!("PASS {label}"),
                        }
                    }
                    Err(why) => {
                        fail += 1;
                        println!("FAIL {label}: {why}");
                    }
                }
            }
        }
    }
    for r in &rules {
        if !covered.contains(&r.rule.id) {
            println!("SKIP {}: no fixture", r.rule.id);
        }
    }
    println!("{pass} passed, {fail} failed");
    Ok(fail == 0)
}

fn tactic_title(t: &str) -> String {
    let s = t.replace('_', " ");
    let mut c = s.chars();
    c.next().map(|f| f.to_uppercase().collect::<String>() + c.as_str()).unwrap_or_default()
}

fn technique_link(t: &str) -> String {
    format!("[{t}](https://attack.mitre.org/techniques/{}/)", t.replace('.', "/"))
}

fn cell(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ").replace('|', "\\|")
}

fn docs(args: &[String]) -> Result<bool> {
    let o = opts(args, &["out"])?;
    let [dir] = o.pos.as_slice() else { bail!("{USAGE}") };
    let (mut rules, errs) = load_rules(Path::new(dir));
    if !errs.is_empty() {
        bail!("{}", errs.join("\n"));
    }
    rules.sort_by(|a, b| a.rule.id.cmp(&b.rule.id));
    let mut md = String::from("# Detection rules\n\n");
    md.push_str(&format!(
        "{} rules, generated from `{}` by `nightjar-rules docs`. Each rule has regression fixtures (alerting and near-miss cases) that `nightjar-rules test` runs.\n\n",
        rules.len(),
        dir.trim_end_matches('/')
    ));
    md.push_str(
        "Logic: single matches one event, sequence links ordered events inside a time window, threshold counts matching events.\n",
    );
    let mut tactics: Vec<&str> = TACTICS.iter().copied().filter(|t| rules.iter().any(|r| r.rule.tactic == *t)).collect();
    for r in &rules {
        if !tactics.contains(&r.rule.tactic.as_str()) {
            tactics.push(&r.rule.tactic);
        }
    }
    for t in tactics {
        let group: Vec<&RuleFile> = rules.iter().filter(|r| r.rule.tactic == t).collect();
        md.push_str(&format!("\n## {} ({})\n\n", tactic_title(t), group.len()));
        md.push_str("| Rule | Title | Platform | Severity | Logic | Techniques | False positives |\n");
        md.push_str("|---|---|---|---|---|---|---|\n");
        for rf in group {
            let r = &rf.rule;
            let logic = match r.logic {
                Logic::Single(_) => "single",
                Logic::Sequence { .. } => "sequence",
                Logic::Threshold { .. } => "threshold",
            };
            let sev = format!("{:?}", r.severity).to_lowercase();
            let platform = if r.platforms.is_empty() {
                rf.path
                    .components()
                    .map(|c| c.as_os_str().to_string_lossy())
                    .find(|c| nightjar_detect::rule::PLATFORMS.contains(&c.as_ref()))
                    .map(|c| c.to_string())
                    .unwrap_or_else(|| "all".into())
            } else {
                r.platforms.join(", ")
            };
            let techs = r.techniques.iter().map(|t| technique_link(t)).collect::<Vec<_>>().join(", ");
            let fps = r.false_positives.iter().map(|f| cell(f)).collect::<Vec<_>>().join(" ");
            md.push_str(&format!("| `{}` | {} | {} | {} | {} | {} | {} |\n", r.id, cell(&r.title), platform, sev, logic, techs, fps));
        }
    }
    match o.flags.get("out").cloned().flatten() {
        Some(out) => {
            std::fs::write(&out, &md).with_context(|| format!("writing {out}"))?;
            println!("wrote {out} ({} rules)", rules.len());
        }
        None => print!("{md}"),
    }
    Ok(true)
}
