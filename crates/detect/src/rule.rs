use std::collections::BTreeMap;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};
use serde_yaml::Value as Y;

use crate::fields::{Ctx, Val, canon};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RuleSpec {
    id: String,
    title: String,
    description: String,
    severity: Severity,
    tactic: String,
    techniques: Vec<String>,
    #[serde(default)]
    references: Vec<String>,
    #[serde(default)]
    false_positives: Vec<String>,
    /// Operating systems the rule applies to (`macos`, `linux`); empty means all.
    #[serde(default)]
    platforms: Vec<String>,
    summary: String,
    when: Option<Y>,
    sequence: Option<SeqSpec>,
    threshold: Option<ThrSpec>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SeqSpec {
    #[serde(default)]
    scope: Scope,
    within: String,
    steps: Vec<StepSpec>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct StepSpec {
    when: Y,
    #[serde(default)]
    capture: BTreeMap<String, String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ThrSpec {
    when: Y,
    by: String,
    count: usize,
    within: String,
    distinct: Option<String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Scope {
    #[default]
    Host,
    /// The same pid, across exec.
    Process,
}

#[derive(Debug)]
pub struct Rule {
    pub id: String,
    pub title: String,
    pub description: String,
    pub severity: Severity,
    pub tactic: String,
    pub techniques: Vec<String>,
    pub references: Vec<String>,
    pub false_positives: Vec<String>,
    pub platforms: Vec<String>,
    pub summary: String,
    pub logic: Logic,
}

#[derive(Debug)]
pub enum Logic {
    Single(Matcher),
    Sequence { scope: Scope, within: Duration, steps: Vec<(Matcher, BTreeMap<String, String>)> },
    Threshold { when: Matcher, by: String, count: usize, within: Duration, distinct: Option<String> },
}

#[derive(Debug)]
pub enum Matcher {
    All(Vec<Matcher>),
    Any(Vec<Matcher>),
    Not(Box<Matcher>),
    Cond { field: String, op: Op, values: Vec<Want>, all: bool },
}

#[derive(Debug)]
pub enum Op {
    Eq,
    Contains,
    StartsWith,
    EndsWith,
    Re,
    Gt,
    Lt,
    Exists,
}

#[derive(Debug)]
pub enum Want {
    Text(String),
    Num(i64),
    Bool(bool),
    Pattern(Regex),
    Capture(String),
}

pub type Captures = BTreeMap<String, String>;

impl Rule {
    pub fn parse(yaml: &str) -> Result<Rule> {
        let spec: RuleSpec = serde_yaml::from_str(yaml)?;
        let id = spec.id.clone();
        compile(spec).with_context(|| format!("rule {id}"))
    }
}

fn compile(s: RuleSpec) -> Result<Rule> {
    if !s.id.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-') {
        bail!("id must be lowercase words joined by hyphens");
    }
    if let Some(p) = s.platforms.iter().find(|p| !PLATFORMS.contains(&p.as_str())) {
        bail!("unknown platform {p}; expected one of {}", PLATFORMS.join(", "));
    }
    let logic = match (s.when, s.sequence, s.threshold) {
        (Some(w), None, None) => Logic::Single(matcher(&w)?),
        (None, Some(q), None) => {
            if q.steps.len() < 2 {
                bail!("a sequence needs at least two steps");
            }
            let steps = q.steps.into_iter().map(|st| Ok((matcher(&st.when)?, st.capture))).collect::<Result<Vec<_>>>()?;
            Logic::Sequence { scope: q.scope, within: duration(&q.within)?, steps }
        }
        (None, None, Some(t)) => {
            if t.count < 2 {
                bail!("a threshold below 2 is a single-event rule");
            }
            Logic::Threshold { when: matcher(&t.when)?, by: t.by, count: t.count, within: duration(&t.within)?, distinct: t.distinct }
        }
        _ => bail!("exactly one of when, sequence or threshold is required"),
    };
    Ok(Rule {
        id: s.id,
        title: s.title,
        description: s.description,
        severity: s.severity,
        tactic: s.tactic,
        techniques: s.techniques,
        references: s.references,
        false_positives: s.false_positives,
        platforms: s.platforms,
        summary: s.summary,
        logic,
    })
}

pub const PLATFORMS: [&str; 2] = ["macos", "linux"];
const MAX_WINDOW_SECS: u64 = 30 * 24 * 3600;
/// Longer values are cut before a regex runs, so one huge argument cannot stall the engine.
const MAX_HAYSTACK: usize = 64 * 1024;

pub fn duration(s: &str) -> Result<Duration> {
    let s = s.trim();
    let (n, unit) = s.split_at(s.find(|c: char| !c.is_ascii_digit()).ok_or_else(|| anyhow!("duration needs a unit: {s}"))?);
    let n: u64 = n.parse().with_context(|| format!("bad duration {s}"))?;
    let per = match unit {
        "s" => 1,
        "m" => 60,
        "h" => 3600,
        _ => bail!("unknown duration unit in {s}"),
    };
    let secs = n.checked_mul(per).filter(|&x| x <= MAX_WINDOW_SECS).ok_or_else(|| anyhow!("duration {s} is longer than 30 days"))?;
    Ok(Duration::from_secs(secs))
}

fn matcher(y: &Y) -> Result<Matcher> {
    let map = y.as_mapping().ok_or_else(|| anyhow!("a condition block must be a mapping"))?;
    let mut parts = Vec::new();
    for (k, v) in map {
        let k = k.as_str().ok_or_else(|| anyhow!("condition keys must be strings"))?;
        parts.push(match k {
            "any" => Matcher::Any(seq(v)?.iter().map(matcher).collect::<Result<_>>()?),
            "all" => Matcher::All(seq(v)?.iter().map(matcher).collect::<Result<_>>()?),
            "not" => Matcher::Not(Box::new(matcher(v)?)),
            _ => cond(k, v)?,
        });
    }
    Ok(if parts.len() == 1 { parts.pop().unwrap() } else { Matcher::All(parts) })
}

fn seq(v: &Y) -> Result<&Vec<Y>> {
    v.as_sequence().ok_or_else(|| anyhow!("any/all take a list"))
}

fn cond(key: &str, v: &Y) -> Result<Matcher> {
    let mut it = key.split('|');
    let field = it.next().unwrap().to_string();
    let mut op = Op::Eq;
    let mut all = false;
    let mut glob = false;
    for m in it {
        match m {
            "contains" => op = Op::Contains,
            "startswith" => op = Op::StartsWith,
            "endswith" => op = Op::EndsWith,
            "re" => op = Op::Re,
            "glob" => glob = true,
            "gt" => op = Op::Gt,
            "lt" => op = Op::Lt,
            "exists" => op = Op::Exists,
            "all" => all = true,
            other => bail!("unknown modifier {other} on {field}"),
        }
    }
    let raw: Vec<&Y> = match v {
        Y::Sequence(s) => s.iter().collect(),
        other => vec![other],
    };
    let mut values = Vec::new();
    for r in raw {
        values.push(match (r, &op) {
            (Y::String(s), _) if s.starts_with('$') && s.len() > 1 => Want::Capture(s[1..].to_string()),
            (Y::String(s), _) if glob => Want::Pattern(glob_regex(s)?),
            (Y::String(s), Op::Re) => Want::Pattern(limited(RegexBuilder::new(s).case_insensitive(true))?),
            (Y::String(s), _) => Want::Text(s.to_lowercase()),
            (Y::Number(n), _) => Want::Num(n.as_i64().ok_or_else(|| anyhow!("only integers are supported"))?),
            (Y::Bool(b), _) => Want::Bool(*b),
            (other, _) => bail!("unsupported value {other:?} for {field}"),
        });
    }
    if glob {
        op = Op::Re;
    }
    Ok(Matcher::Cond { field, op, values, all })
}

/// `*` stops at a slash, `**` crosses them, `?` is one character.
pub fn glob_regex(g: &str) -> Result<Regex> {
    let mut re = String::from("^");
    let mut chars = g.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '*' if chars.peek() == Some(&'*') => {
                chars.next();
                re.push_str(".*");
            }
            '*' => re.push_str("[^/]*"),
            '?' => re.push_str("[^/]"),
            c => re.push_str(&regex::escape(&c.to_string())),
        }
    }
    re.push('$');
    limited(RegexBuilder::new(&re).case_insensitive(true))
}

fn limited(b: &mut RegexBuilder) -> Result<Regex> {
    Ok(b.size_limit(1 << 20).dfa_size_limit(1 << 20).build()?)
}

fn cut(s: &str) -> &str {
    if s.len() <= MAX_HAYSTACK {
        return s;
    }
    let mut end = MAX_HAYSTACK;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

impl Matcher {
    pub fn eval(&self, ctx: &Ctx, caps: &Captures) -> bool {
        match self {
            Matcher::All(v) => v.iter().all(|m| m.eval(ctx, caps)),
            Matcher::Any(v) => v.iter().any(|m| m.eval(ctx, caps)),
            Matcher::Not(m) => !m.eval(ctx, caps),
            Matcher::Cond { field, op, values, all } => {
                let got = ctx.field(field);
                if let Op::Exists = op {
                    let want = !matches!(values.first(), Some(Want::Bool(false)));
                    return got.is_empty() != want;
                }
                let hit = |w: &Want| got.iter().any(|g| test(op, g, w, caps));
                if *all { values.iter().all(hit) } else { values.iter().any(hit) }
            }
        }
    }
}

fn test(op: &Op, got: &Val, want: &Want, caps: &Captures) -> bool {
    let text = || got.as_text().to_lowercase();
    match (op, want) {
        (_, Want::Capture(name)) => caps.get(name).is_some_and(|c| canon(&c.to_lowercase()) == canon(&text())),
        (Op::Re, Want::Pattern(r)) => r.is_match(cut(&got.as_text())),
        (Op::Gt, Want::Num(n)) => matches!(got, Val::N(g) if g > n),
        (Op::Lt, Want::Num(n)) => matches!(got, Val::N(g) if g < n),
        (Op::Eq, Want::Num(n)) => matches!(got, Val::N(g) if g == n),
        (Op::Eq, Want::Bool(b)) => matches!(got, Val::B(g) if g == b),
        (Op::Eq, Want::Text(t)) => text() == *t,
        (Op::Contains, Want::Text(t)) => text().contains(t.as_str()),
        (Op::StartsWith, Want::Text(t)) => text().starts_with(t.as_str()),
        (Op::EndsWith, Want::Text(t)) => text().ends_with(t.as_str()),
        _ => false,
    }
}
