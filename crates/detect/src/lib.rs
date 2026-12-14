//! Streaming detection over Nightjar telemetry: single-event, sequence and threshold rules
//! evaluated against each event plus the lineage of the process it concerns.

pub mod fields;
pub mod rule;

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::Path;

use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use nightjar_proto::{Body, Event};
use serde::Serialize;

pub use fields::{Ctx, ProcInfo, Val};
pub use rule::{Logic, Rule, Scope, Severity};

/// Lets the engine ask the server's process table about images it has not seen this run.
pub trait Lineage {
    fn lookup(&self, host: &str, key: &str) -> Option<ProcInfo>;
}

impl Lineage for () {
    fn lookup(&self, _: &str, _: &str) -> Option<ProcInfo> {
        None
    }
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Alert {
    pub rule: String,
    pub title: String,
    pub severity: Severity,
    pub tactic: String,
    pub techniques: Vec<String>,
    pub host: String,
    pub time: DateTime<Utc>,
    pub process: String,
    pub events: Vec<i64>,
    pub summary: String,
}

struct Partial {
    step: usize,
    started: DateTime<Utc>,
    caps: rule::Captures,
    events: Vec<i64>,
}

const CACHE_CAP: usize = 400_000;
const CACHE_BYTES: usize = 256 << 20;
const ARGS_BYTES: usize = 8 << 10;
const PARTIALS_PER_SCOPE: usize = 1024;
const WINDOW_CAP: usize = 4096;
const SWEEP_EVERY: u64 = 4096;
const MAX_DEPTH: usize = 32;

#[derive(Default)]
struct Window {
    events: VecDeque<(DateTime<Utc>, String, i64)>,
    tags: HashMap<String, usize>,
}

impl Window {
    fn push(&mut self, t: DateTime<Utc>, tag: String, eid: i64) {
        *self.tags.entry(tag.clone()).or_default() += 1;
        self.events.push_back((t, tag, eid));
    }

    fn pop(&mut self) {
        if let Some((_, tag, _)) = self.events.pop_front()
            && let Some(n) = self.tags.get_mut(&tag)
        {
            *n -= 1;
            if *n == 0 {
                self.tags.remove(&tag);
            }
        }
    }
}

type ScopeKey = (usize, String);

pub struct Engine {
    rules: Vec<Rule>,
    cache: HashMap<String, Box<ProcInfo>>,
    cache_bytes: usize,
    order: VecDeque<String>,
    partials: HashMap<ScopeKey, Vec<Partial>>,
    windows: HashMap<ScopeKey, Window>,
    fired: HashSet<ScopeKey>,
    seen: u64,
    platforms: HashMap<String, String>,
}

impl Engine {
    pub fn new(rules: Vec<Rule>) -> Self {
        Self {
            rules,
            cache: HashMap::new(),
            cache_bytes: 0,
            order: VecDeque::new(),
            partials: HashMap::new(),
            windows: HashMap::new(),
            fired: HashSet::new(),
            seen: 0,
            platforms: HashMap::new(),
        }
    }

    pub fn load_dir(dir: &Path) -> Result<Self> {
        let mut rules = Vec::new();
        let mut paths: Vec<_> = walk(dir)?;
        paths.sort();
        for p in paths {
            let text = std::fs::read_to_string(&p)?;
            let mut rule = Rule::parse(&text).with_context(|| p.display().to_string())?;
            // rules/macos/x.yml applies to macOS hosts unless the rule names its platforms itself.
            if rule.platforms.is_empty()
                && let Some(sub) = p.strip_prefix(dir).ok().and_then(|r| r.components().next()).and_then(|c| c.as_os_str().to_str())
                && rule::PLATFORMS.contains(&sub)
            {
                rule.platforms = vec![sub.to_string()];
            }
            rules.push(rule);
        }
        let mut ids = HashSet::new();
        for r in &rules {
            anyhow::ensure!(ids.insert(r.id.clone()), "duplicate rule id {}", r.id);
        }
        Ok(Self::new(rules))
    }

    pub fn rules(&self) -> &[Rule] {
        &self.rules
    }

    /// Records a host's operating system so platform-specific rules only run where they apply.
    /// Accepts strings like `macos`, `macOS 15.2` or `Linux 6.8`. A host whose system is not
    /// recognised is checked against every rule, so a new client never silently loses coverage.
    pub fn set_platform(&mut self, host: &str, os: &str) {
        let word = os.split_whitespace().next().unwrap_or("").to_ascii_lowercase();
        let platform = match word.as_str() {
            "macos" | "darwin" | "osx" | "mac" => Some("macos"),
            "linux" => Some("linux"),
            _ => None,
        };
        match platform {
            Some(p) if self.platforms.get(host).map(String::as_str) != Some(p) => {
                self.platforms.insert(host.to_string(), p.to_string());
            }
            Some(_) => {}
            None => {
                self.platforms.remove(host);
            }
        }
    }

    fn remember(&mut self, host: &str, mut info: ProcInfo) {
        slim(&mut info.args);
        let k = cache_key(host, &info.key);
        if self.cache.len() == CACHE_CAP / 2 && self.cache.capacity() < CACHE_CAP * 2 {
            // Eviction leaves tombstones; sizing for twice the cap once means the table never
            // doubles while full.
            self.cache.reserve(CACHE_CAP * 2 - self.cache.len());
        }
        self.cache_bytes += weight(&info);
        match self.cache.insert(k.clone(), Box::new(info)) {
            Some(old) => self.cache_bytes -= weight(&old),
            None => self.order.push_back(k),
        }
        while self.order.len() > CACHE_CAP || self.cache_bytes > CACHE_BYTES {
            let Some(old) = self.order.pop_front() else { break };
            if let Some(p) = self.cache.remove(&old) {
                self.cache_bytes -= weight(&p);
            }
        }
    }

    /// Drops sequence and threshold state that can no longer complete, so idle hosts, exited
    /// processes and one-off groups do not accumulate.
    fn sweep(&mut self, now: DateTime<Utc>) {
        let Self { rules, partials, windows, .. } = self;
        partials.retain(|(i, _), slot| {
            let within = window_of(&rules[*i]);
            slot.retain(|p| now - p.started <= within);
            !slot.is_empty()
        });
        windows.retain(|(i, _), w| w.events.back().is_some_and(|(t, _, _)| *t <= now && now - *t <= window_of(&rules[*i])));
    }

    fn get(&self, host: &str, key: &str, lineage: &dyn Lineage) -> Option<ProcInfo> {
        self.cache.get(&cache_key(host, key)).map(|p| (**p).clone()).or_else(|| lineage.lookup(host, key))
    }

    fn learn(&mut self, ev: &Event) -> (ProcInfo, ProcInfo) {
        let host = &ev.host;
        let known_args = self.cache.get(&cache_key(host, &ev.actor.key.0)).map(|p| p.args.clone()).unwrap_or_default();
        let actor = ProcInfo::from_process(&ev.actor, known_args);
        self.remember(host, actor.clone());
        let subject = match &ev.body {
            Body::Exec { target, args, .. } => {
                let t = ProcInfo::from_process(target, args.clone());
                self.remember(host, t.clone());
                t
            }
            Body::Fork { child } => {
                let c = ProcInfo::from_process(child, actor.args.clone());
                self.remember(host, c);
                actor.clone()
            }
            _ => actor.clone(),
        };
        (actor, subject)
    }

    pub fn evaluate(&mut self, ev: &Event, event_id: i64, lineage: &dyn Lineage) -> Vec<Alert> {
        let (actor, subject) = self.learn(ev);
        let parent = subject.parent.as_deref().and_then(|k| self.get(&ev.host, k, lineage));
        let mut ancestors = Vec::new();
        let mut cur = parent.clone();
        while let Some(p) = cur {
            if ancestors.len() >= MAX_DEPTH || ancestors.iter().any(|a: &ProcInfo| a.key == p.key) {
                break;
            }
            cur = p.parent.as_deref().and_then(|k| self.get(&ev.host, k, lineage));
            ancestors.push(p);
        }
        let ctx = Ctx { ev, subject, actor, parent, ancestors };

        let os = self.platforms.get(&ev.host).cloned();
        let mut out = Vec::new();
        for i in 0..self.rules.len() {
            let p = &self.rules[i].platforms;
            if let Some(os) = &os
                && !p.is_empty()
                && !p.contains(os)
            {
                continue;
            }
            if let Some(a) = self.eval_rule(i, &ctx, event_id) {
                out.push(a);
            }
        }
        if self.fired.len() > 200_000 {
            self.fired.clear();
        }
        self.seen += 1;
        if self.seen.is_multiple_of(SWEEP_EVERY) {
            self.sweep(ctx.ev.time);
        }
        out
    }

    fn eval_rule(&mut self, i: usize, ctx: &Ctx, eid: i64) -> Option<Alert> {
        let empty = rule::Captures::new();
        let now = ctx.ev.time;
        let rule = &self.rules[i];
        match &rule.logic {
            Logic::Single(m) => {
                if !m.eval(ctx, &empty) {
                    return None;
                }
                let pid = ctx.subject.key.split('.').next().unwrap_or("");
                let once = (i, format!("{}/{pid}/{}", ctx.ev.host, render(&rule.summary, ctx)));
                if !self.fired.insert(once) {
                    return None;
                }
                Some(self.alert(i, ctx, vec![eid]))
            }
            Logic::Sequence { scope, within, steps } => {
                let scope_key = match scope {
                    Scope::Host => ctx.ev.host.clone(),
                    Scope::Process => format!("{}/{}", ctx.ev.host, ctx.actor.key.split('.').next().unwrap_or("")),
                };
                let within = chrono::Duration::from_std(*within).ok()?;
                let key = (i, scope_key);
                let mut done = None;
                if let Some(slot) = self.partials.get_mut(&key) {
                    slot.retain(|p| p.started <= now && now - p.started <= within);
                    for p in slot.iter_mut() {
                        let (m, caps) = &steps[p.step];
                        if m.eval(ctx, &p.caps) {
                            capture(ctx, caps, &mut p.caps);
                            p.events.push(eid);
                            p.step += 1;
                            if p.step == steps.len() {
                                done = Some(p.events.clone());
                                break;
                            }
                        }
                    }
                    if done.is_some() {
                        slot.retain(|p| p.step < steps.len());
                    }
                    if slot.is_empty() {
                        self.partials.remove(&key);
                    }
                }
                if let Some(evs) = done {
                    return Some(self.alert(i, ctx, evs));
                }
                let (m0, caps0) = &steps[0];
                if !m0.eval(ctx, &empty) {
                    return None;
                }
                let mut caps = rule::Captures::new();
                capture(ctx, caps0, &mut caps);
                let slot = self.partials.entry(key.clone()).or_default();
                if slot.iter().any(|p| p.step == 1 && p.caps == caps) {
                    return None;
                }
                let flooded = slot.len() >= PARTIALS_PER_SCOPE;
                if flooded {
                    slot.remove(0);
                }
                slot.push(Partial { step: 1, started: now, caps, events: vec![eid] });
                if flooded && self.fired.insert((i, format!("flood/{}", key.1))) {
                    return Some(self.flood_alert(i, ctx, eid));
                }
                None
            }
            Logic::Threshold { when, by, count, within, distinct } => {
                if !when.eval(ctx, &empty) {
                    return None;
                }
                let group = ctx.field(by).first().map(Val::as_text).unwrap_or_default();
                let tag = distinct.as_ref().and_then(|d| ctx.field(d).first().map(Val::as_text)).unwrap_or_else(|| eid.to_string());
                let within = chrono::Duration::from_std(*within).ok()?;
                let key = (i, format!("{}/{group}", ctx.ev.host));
                let w = self.windows.entry(key.clone()).or_default();
                w.push(now, tag, eid);
                while w.events.front().is_some_and(|(t, _, _)| *t > now || now - *t > within) || w.events.len() > WINDOW_CAP {
                    w.pop();
                }
                if w.tags.len() < *count {
                    return None;
                }
                let evs: Vec<i64> = w.events.iter().rev().take(50).map(|(_, _, e)| *e).collect::<Vec<_>>().into_iter().rev().collect();
                self.windows.remove(&key);
                Some(self.alert(i, ctx, evs))
            }
        }
    }

    fn alert(&self, i: usize, ctx: &Ctx, events: Vec<i64>) -> Alert {
        let r = &self.rules[i];
        Alert {
            rule: r.id.clone(),
            title: r.title.clone(),
            severity: r.severity,
            tactic: r.tactic.clone(),
            techniques: r.techniques.clone(),
            host: ctx.ev.host.clone(),
            time: ctx.ev.time,
            process: ctx.subject.key.clone(),
            events,
            summary: render(&r.summary, ctx),
        }
    }
}

impl Engine {
    /// A sequence rule had to drop pending matches to stay within its memory budget. That only
    /// happens when something starts thousands of first steps in one window, which is itself
    /// worth a look and may be an attempt to push a real first step out.
    fn flood_alert(&self, i: usize, ctx: &Ctx, eid: i64) -> Alert {
        let r = &self.rules[i];
        Alert {
            rule: "detection-state-flooded".into(),
            title: "Detection state flooded".into(),
            severity: Severity::Medium,
            tactic: "defense-evasion".into(),
            techniques: vec!["T1562".into()],
            host: ctx.ev.host.clone(),
            time: ctx.ev.time,
            process: ctx.subject.key.clone(),
            events: vec![eid],
            summary: format!(
                "{} started over {PARTIALS_PER_SCOPE} partial matches of {} in one window; the oldest were dropped",
                ctx.actor.path, r.id
            ),
        }
    }
}

fn window_of(r: &Rule) -> chrono::Duration {
    match &r.logic {
        Logic::Sequence { within, .. } | Logic::Threshold { within, .. } => chrono::Duration::from_std(*within).unwrap_or_default(),
        Logic::Single(_) => chrono::Duration::zero(),
    }
}

fn cache_key(host: &str, key: &str) -> String {
    format!("{host}\u{0}{key}")
}

fn weight(p: &ProcInfo) -> usize {
    p.path.len() + p.key.len() + p.args.iter().map(|a| a.len() + 24).sum::<usize>() + 160
}

/// Cached images keep at most ARGS_BYTES of argv; the full argv stays in the stored event.
fn slim(args: &mut Vec<String>) {
    let mut budget = ARGS_BYTES;
    let mut keep = 0;
    for a in args.iter_mut() {
        if budget == 0 {
            break;
        }
        if a.len() > budget {
            let mut end = budget;
            while !a.is_char_boundary(end) {
                end -= 1;
            }
            a.truncate(end);
            a.shrink_to_fit();
        }
        budget -= a.len();
        keep += 1;
    }
    args.truncate(keep);
    args.shrink_to_fit();
}

fn capture(ctx: &Ctx, wanted: &std::collections::BTreeMap<String, String>, into: &mut rule::Captures) {
    for (name, field) in wanted {
        if let Some(v) = ctx.field(field).first() {
            into.insert(name.clone(), v.as_text());
        }
    }
}

/// Fills `{field}` placeholders; long values are cut so one alert cannot carry a megabyte of argv.
pub fn render(template: &str, ctx: &Ctx) -> String {
    let mut out = String::new();
    let mut rest = template;
    while let Some(start) = rest.find('{') {
        out.push_str(&rest[..start]);
        let Some(end) = rest[start..].find('}') else {
            out.push_str(&rest[start..]);
            return out;
        };
        let field = &rest[start + 1..start + end];
        let v = ctx.field(field).first().map(Val::as_text).unwrap_or_else(|| "?".into());
        out.extend(v.chars().take(240));
        rest = &rest[start + end + 1..];
    }
    out.push_str(rest);
    out
}

fn walk(dir: &Path) -> Result<Vec<std::path::PathBuf>> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(dir).with_context(|| format!("reading {}", dir.display()))? {
        let p = e?.path();
        if p.is_dir() {
            if p.file_name().is_some_and(|n| n == "fixtures") {
                continue;
            }
            out.extend(walk(&p)?);
        } else if p.extension().is_some_and(|x| x == "yml" || x == "yaml") {
            out.push(p);
        }
    }
    Ok(out)
}
