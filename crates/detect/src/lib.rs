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
const PARTIALS_PER_SCOPE: usize = 64;
const MAX_DEPTH: usize = 32;

type Window = VecDeque<(DateTime<Utc>, String, i64)>;

pub struct Engine {
    rules: Vec<Rule>,
    cache: HashMap<(String, String), ProcInfo>,
    order: VecDeque<(String, String)>,
    partials: HashMap<(usize, String), Vec<Partial>>,
    windows: HashMap<(usize, String), Window>,
    fired: HashSet<(usize, String)>,
}

impl Engine {
    pub fn new(rules: Vec<Rule>) -> Self {
        Self {
            rules,
            cache: HashMap::new(),
            order: VecDeque::new(),
            partials: HashMap::new(),
            windows: HashMap::new(),
            fired: HashSet::new(),
        }
    }

    pub fn load_dir(dir: &Path) -> Result<Self> {
        let mut rules = Vec::new();
        let mut paths: Vec<_> = walk(dir)?;
        paths.sort();
        for p in paths {
            let text = std::fs::read_to_string(&p)?;
            rules.push(Rule::parse(&text).with_context(|| p.display().to_string())?);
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

    fn remember(&mut self, host: &str, info: ProcInfo) {
        let k = (host.to_string(), info.key.clone());
        if self.cache.insert(k.clone(), info).is_none() {
            self.order.push_back(k);
            if self.order.len() > CACHE_CAP
                && let Some(old) = self.order.pop_front()
            {
                self.cache.remove(&old);
            }
        }
    }

    fn get(&self, host: &str, key: &str, lineage: &dyn Lineage) -> Option<ProcInfo> {
        self.cache.get(&(host.to_string(), key.to_string())).cloned().or_else(|| lineage.lookup(host, key))
    }

    fn learn(&mut self, ev: &Event) -> (ProcInfo, ProcInfo) {
        let host = &ev.host;
        let known_args = self.cache.get(&(host.clone(), ev.actor.key.0.clone())).map(|p| p.args.clone()).unwrap_or_default();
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

        let mut out = Vec::new();
        for i in 0..self.rules.len() {
            if let Some(a) = self.eval_rule(i, &ctx, event_id) {
                out.push(a);
            }
        }
        if self.fired.len() > 200_000 {
            self.fired.clear();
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
                let slot = self.partials.entry((i, scope_key)).or_default();
                slot.retain(|p| now - p.started <= within);
                let mut done = None;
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
                if let Some(evs) = done {
                    slot.retain(|p| p.step < steps.len());
                    return Some(self.alert(i, ctx, evs));
                }
                let (m0, caps0) = &steps[0];
                if m0.eval(ctx, &empty) {
                    let mut caps = rule::Captures::new();
                    capture(ctx, caps0, &mut caps);
                    if slot.iter().any(|p| p.step == 1 && p.caps == caps) {
                        return None;
                    }
                    if slot.len() >= PARTIALS_PER_SCOPE {
                        slot.remove(0);
                    }
                    slot.push(Partial { step: 1, started: now, caps, events: vec![eid] });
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
                let w = self.windows.entry((i, format!("{}/{group}", ctx.ev.host))).or_default();
                w.push_back((now, tag, eid));
                while w.front().is_some_and(|(t, _, _)| now - *t > within) {
                    w.pop_front();
                }
                let n = w.iter().map(|(_, t, _)| t).collect::<HashSet<_>>().len();
                if n < *count {
                    return None;
                }
                let evs: Vec<i64> = w.iter().rev().take(50).map(|(_, _, e)| *e).collect::<Vec<_>>().into_iter().rev().collect();
                w.clear();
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
            out.extend(walk(&p)?);
        } else if p.extension().is_some_and(|x| x == "yml" || x == "yaml") {
            out.push(p);
        }
    }
    Ok(out)
}
