//! Converts Sigma rules for macOS and Linux process_creation and file events into Nightjar rules.
//! Anything that would change what a rule matches is reported and the rule is skipped.

use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context, Result, anyhow, bail, ensure};
use nightjar_detect::Rule;
use regex::RegexBuilder;
use serde::Deserialize;
use serde_yaml::{Mapping, Value as Y};

const USAGE: &str = "usage: sigma-import [--out DIR] [--dry-run] [--private-paths] PATH...

Reads Sigma rules (files, or directories searched recursively for .yml and .yaml), writes one
Nightjar rule per convertible Sigma rule into DIR (default: sigma-out), and prints a report of what
was converted and why anything was skipped.

  --out DIR        where converted rules are written
  --dry-run        convert and report, write nothing
  --private-paths  also match /private/tmp, /private/var and /private/etc where a value is
                   anchored at /tmp, /var or /etc (macOS reports the /private form)";

struct Opts {
    out: PathBuf,
    dry_run: bool,
    private_paths: bool,
    inputs: Vec<PathBuf>,
}

fn main() -> ExitCode {
    let opts = match parse_args() {
        Ok(o) => o,
        Err(e) => {
            eprintln!("{e}\n\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    match run(&opts) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e:#}");
            ExitCode::FAILURE
        }
    }
}

fn parse_args() -> Result<Opts> {
    let mut o = Opts { out: PathBuf::from("sigma-out"), dry_run: false, private_paths: false, inputs: vec![] };
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "-h" | "--help" => {
                println!("{USAGE}");
                std::process::exit(0);
            }
            "--out" => o.out = args.next().ok_or_else(|| anyhow!("--out needs a directory"))?.into(),
            "--dry-run" => o.dry_run = true,
            "--private-paths" => o.private_paths = true,
            f if f.starts_with('-') => bail!("unknown option {f}"),
            p => o.inputs.push(p.into()),
        }
    }
    ensure!(!o.inputs.is_empty(), "no input paths given");
    Ok(o)
}

fn run(opts: &Opts) -> Result<()> {
    let mut files = Vec::new();
    for i in &opts.inputs {
        if i.is_dir() {
            walk(i, &mut files)?;
        } else {
            files.push(i.clone());
        }
    }
    files.sort();
    if !opts.dry_run {
        std::fs::create_dir_all(&opts.out).with_context(|| format!("creating {}", opts.out.display()))?;
    }
    let mut ids = HashSet::new();
    let mut converted = 0;
    let mut reasons: BTreeMap<String, usize> = BTreeMap::new();
    for f in &files {
        let shown = f.display().to_string();
        let res = std::fs::read_to_string(f).map_err(anyhow::Error::from).and_then(|t| convert_file(&t, &shown, opts));
        match res {
            Ok(c) if !ids.insert(c.id.clone()) => {
                *reasons.entry("generated id collides with another rule".into()).or_default() += 1;
                println!("skip  {shown}: generated id {} collides with another rule", c.id);
            }
            Ok(c) => {
                converted += 1;
                println!("ok    {shown} -> {}", c.id);
                for w in &c.warnings {
                    println!("      note: {w}");
                }
                if !opts.dry_run {
                    let dest = opts.out.join(format!("{}.yml", c.id));
                    std::fs::write(&dest, &c.yaml).with_context(|| format!("writing {}", dest.display()))?;
                }
            }
            Err(e) => {
                let reason = format!("{e:#}");
                println!("skip  {shown}: {reason}");
                *reasons.entry(category(&reason)).or_default() += 1;
            }
        }
    }
    let skipped = files.len() - converted;
    println!("\nconverted {converted} of {}, skipped {skipped}", files.len());
    for (r, n) in &reasons {
        println!("  {n:>4}  {r}");
    }
    Ok(())
}

/// Groups skip reasons for the summary by dropping the specific field, modifier or value.
fn category(reason: &str) -> String {
    reason.split(" '").next().unwrap_or(reason).split(':').next().unwrap_or(reason).trim().to_string()
}

fn walk(dir: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    for e in std::fs::read_dir(dir).with_context(|| format!("reading {}", dir.display()))? {
        let p = e?.path();
        if p.is_dir() {
            walk(&p, out)?;
        } else if p.extension().is_some_and(|x| x == "yml" || x == "yaml") {
            out.push(p);
        }
    }
    Ok(())
}

struct Converted {
    id: String,
    yaml: String,
    warnings: Vec<String>,
}

fn convert_file(text: &str, source: &str, opts: &Opts) -> Result<Converted> {
    let docs: Vec<Y> =
        serde_yaml::Deserializer::from_str(text).map(Y::deserialize).collect::<Result<_, _>>().context("not valid YAML")?;
    ensure!(docs.len() == 1, "file holds {} YAML documents (a rule collection); split it into single rules first", docs.len());
    let mut warnings = Vec::new();
    let (id, yaml) = convert(&docs[0], source, opts, &mut warnings)?;
    Rule::parse(&yaml).with_context(|| format!("internal error: Nightjar rejected the generated rule:\n{yaml}"))?;
    Ok(Converted { id, yaml, warnings })
}

#[derive(Clone, Copy, PartialEq)]
enum Cat {
    Exec,
    FileEvent,
    FileRename,
    FileDelete,
}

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

fn convert(doc: &Y, source: &str, opts: &Opts, warnings: &mut Vec<String>) -> Result<(String, String)> {
    let m = doc.as_mapping().ok_or_else(|| anyhow!("not a Sigma rule: the document is not a mapping"))?;
    let get = |k: &str| m.get(k);
    let text = |k: &str| get(k).and_then(Y::as_str).map(str::trim).filter(|s| !s.is_empty());

    if let Some(a) = text("action") {
        bail!("rule collection action '{a}' is not supported");
    }
    if get("correlation").is_some() {
        bail!("correlation rules are not supported");
    }
    if let Some(s) = text("status")
        && (s == "deprecated" || s == "unsupported")
    {
        bail!("rule status is '{s}'");
    }
    let title = text("title").ok_or_else(|| anyhow!("rule has no title"))?;

    let ls = get("logsource").and_then(Y::as_mapping).ok_or_else(|| anyhow!("rule has no logsource"))?;
    let ls_text = |k: &str| ls.get(k).and_then(Y::as_str);
    let product = ls_text("product").ok_or_else(|| anyhow!("logsource has no product; only macos and linux are imported"))?;
    ensure!(product == "macos" || product == "linux", "logsource product '{product}' is not supported (macos, linux)");
    if let Some(s) = ls_text("service") {
        bail!("logsource service '{s}' is not supported; only process_creation and file categories map to Nightjar events");
    }
    let category = ls_text("category").ok_or_else(|| anyhow!("logsource has no category"))?;
    let (cat, kinds): (Cat, &[&str]) = match category {
        "process_creation" => (Cat::Exec, &["exec"]),
        "file_event" => (Cat::FileEvent, &["file_create", "file_write", "file_rename"]),
        "file_rename" => (Cat::FileRename, &["file_rename"]),
        "file_delete" => (Cat::FileDelete, &["file_delete"]),
        c => bail!("logsource category '{c}' is not supported (process_creation, file_event, file_rename, file_delete)"),
    };

    let det = get("detection").and_then(Y::as_mapping).ok_or_else(|| anyhow!("rule has no detection"))?;
    let logic = detection(det, cat, opts)?;

    let severity = match text("level") {
        Some("informational") => {
            warnings.push("level informational has no Nightjar equivalent; written as severity low".into());
            "low"
        }
        Some(l @ ("low" | "medium" | "high" | "critical")) => l,
        Some(l) => bail!("unknown level '{l}'"),
        None => bail!("rule has no level, so no severity can be set"),
    };

    let mut tactics = Vec::new();
    let mut techniques = Vec::new();
    for t in strings(get("tags")) {
        let Some(rest) = t.to_ascii_lowercase().strip_prefix("attack.").map(str::to_string) else { continue };
        let norm = rest.replace('-', "_");
        if TACTICS.contains(&norm.as_str()) {
            if !tactics.contains(&norm) {
                tactics.push(norm);
            }
        } else if rest.starts_with('t') && rest[1..].chars().next().is_some_and(|c| c.is_ascii_digit()) {
            let tech = rest.to_ascii_uppercase();
            if !techniques.contains(&tech) {
                techniques.push(tech);
            }
        }
    }
    let tactic = match tactics.len() {
        0 => {
            warnings.push("no ATT&CK tactic tag; tactic written as unknown".into());
            "unknown".to_string()
        }
        1 => tactics[0].clone(),
        _ => {
            warnings.push(format!("Nightjar rules carry one tactic; kept {}, dropped {}", tactics[0], tactics[1..].join(", ")));
            tactics[0].clone()
        }
    };
    if techniques.is_empty() {
        warnings.push("no ATT&CK technique tags".into());
    }

    let sigma_id = text("id");
    let id = nightjar_id(title, sigma_id);
    let mut description = match text("description") {
        Some(d) => d.to_string(),
        None => {
            warnings.push("no description; the title is used".into());
            title.to_string()
        }
    };
    let mut prov = vec![format!("Imported from Sigma rule {}", sigma_id.unwrap_or("without an id"))];
    if let Some(a) = text("author") {
        prov.push(format!("author {a}"));
    }
    if let Some(l) = text("license") {
        prov.push(format!("license {l}"));
    }
    description = format!("{}\n\n{}.", description.trim_end(), prov.join(", "));

    let summary = match cat {
        Cat::Exec => "{parent.name} started {proc.name}: {cmdline}",
        Cat::FileEvent => "{proc.name} wrote {path}",
        Cat::FileRename => "{proc.name} renamed {from} to {path}",
        Cat::FileDelete => "{proc.name} deleted {path}",
    };
    let kind = if kinds.len() == 1 { Y::from(kinds[0]) } else { Y::Sequence(kinds.iter().map(|k| Y::from(*k)).collect()) };
    let when = emit(&Node::All(vec![Node::Raw("kind".into(), kind), logic]).simplify());

    let mut out = Mapping::new();
    out.insert("id".into(), id.clone().into());
    out.insert("title".into(), title.into());
    out.insert("description".into(), description.into());
    out.insert("severity".into(), severity.into());
    out.insert("tactic".into(), tactic.into());
    out.insert("techniques".into(), Y::Sequence(techniques.into_iter().map(Y::from).collect()));
    let refs = strings(get("references"));
    if !refs.is_empty() {
        out.insert("references".into(), Y::Sequence(refs.into_iter().map(Y::from).collect()));
    }
    let fps = strings(get("falsepositives"));
    if !fps.is_empty() {
        out.insert("false_positives".into(), Y::Sequence(fps.into_iter().map(Y::from).collect()));
    }
    out.insert("summary".into(), summary.into());
    out.insert("when".into(), Y::Mapping(when));
    let body = serde_yaml::to_string(&Y::Mapping(out))?;
    Ok((id, format!("# Imported from Sigma: {source}\n{body}")))
}

fn strings(v: Option<&Y>) -> Vec<String> {
    match v {
        Some(Y::String(s)) => vec![s.clone()],
        Some(Y::Sequence(s)) => s.iter().filter_map(|x| x.as_str().map(str::to_string)).collect(),
        _ => vec![],
    }
}

fn nightjar_id(title: &str, sigma_id: Option<&str>) -> String {
    let mut slug = String::new();
    for c in title.to_ascii_lowercase().chars() {
        if c.is_ascii_alphanumeric() {
            slug.push(c);
        } else if !slug.ends_with('-') && !slug.is_empty() {
            slug.push('-');
        }
    }
    let mut slug: String = slug.chars().take(48).collect();
    while slug.ends_with('-') {
        slug.pop();
    }
    let tag: String = match sigma_id {
        Some(s) => s.chars().filter(char::is_ascii_hexdigit).take(8).collect::<String>().to_ascii_lowercase(),
        None => format!("{:08x}", fnv(title) as u32),
    };
    format!("sigma-{slug}-{tag}")
}

fn fnv(s: &str) -> u64 {
    s.bytes().fold(0xcbf29ce484222325, |h, b| (h ^ b as u64).wrapping_mul(0x100000001b3))
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Op {
    Eq,
    Contains,
    StartsWith,
    EndsWith,
    Re,
}

impl Op {
    fn modifier(self) -> Option<&'static str> {
        match self {
            Op::Eq => None,
            Op::Contains => Some("contains"),
            Op::StartsWith => Some("startswith"),
            Op::EndsWith => Some("endswith"),
            Op::Re => Some("re"),
        }
    }
}

#[derive(Clone, Debug)]
enum Node {
    All(Vec<Node>),
    Any(Vec<Node>),
    Not(Box<Node>),
    Cond { field: String, op: Op, values: Vec<String>, all: bool },
    Exists(String, bool),
    Raw(String, Y),
}

impl Node {
    fn simplify(self) -> Node {
        match self {
            Node::All(v) | Node::Any(v) if v.len() == 1 => v.into_iter().next().unwrap().simplify(),
            Node::All(v) => {
                Node::All(v.into_iter().map(Node::simplify).flat_map(|n| if let Node::All(x) = n { x } else { vec![n] }).collect())
            }
            Node::Any(v) => {
                Node::Any(v.into_iter().map(Node::simplify).flat_map(|n| if let Node::Any(x) = n { x } else { vec![n] }).collect())
            }
            Node::Not(n) => match n.simplify() {
                Node::Not(inner) => *inner,
                Node::Exists(f, b) => Node::Exists(f, !b),
                other => Node::Not(Box::new(other)),
            },
            other => other,
        }
    }
}

fn emit(n: &Node) -> Mapping {
    let mut m = Mapping::new();
    match n {
        Node::Cond { field, op, values, all } => {
            let mut key = field.clone();
            if let Some(md) = op.modifier() {
                key = format!("{key}|{md}");
            }
            if *all {
                key.push_str("|all");
            }
            let v = if values.len() == 1 {
                Y::from(values[0].clone())
            } else {
                Y::Sequence(values.iter().cloned().map(Y::from).collect())
            };
            m.insert(key.into(), v);
        }
        Node::Exists(f, b) => {
            m.insert(format!("{f}|exists").into(), (*b).into());
        }
        Node::Raw(k, v) => {
            m.insert(k.clone().into(), v.clone());
        }
        Node::Not(x) => {
            m.insert("not".into(), Y::Mapping(emit(x)));
        }
        Node::Any(v) => {
            m.insert("any".into(), Y::Sequence(v.iter().map(|x| Y::Mapping(emit(x))).collect()));
        }
        Node::All(v) => {
            let parts: Vec<Mapping> = v.iter().map(emit).collect();
            let mut seen = HashSet::new();
            let distinct = parts.iter().flat_map(|p| p.keys()).all(|k| seen.insert(k.clone()));
            if distinct {
                for p in parts {
                    m.extend(p);
                }
            } else {
                m.insert("all".into(), Y::Sequence(parts.into_iter().map(Y::Mapping).collect()));
            }
        }
    }
    m
}

fn detection(det: &Mapping, cat: Cat, opts: &Opts) -> Result<Node> {
    let mut named: Vec<(String, Node)> = Vec::new();
    let mut condition = None;
    for (k, v) in det {
        let k = k.as_str().ok_or_else(|| anyhow!("detection keys must be strings"))?;
        match k {
            "condition" => condition = Some(v),
            "timeframe" => bail!("timeframe (a correlation window) is not supported"),
            _ => named.push((k.to_string(), search(k, v, cat, opts)?)),
        }
    }
    let cond = condition.ok_or_else(|| anyhow!("detection has no condition"))?;
    let exprs: Vec<&str> = match cond {
        Y::String(s) => vec![s.as_str()],
        Y::Sequence(s) => {
            s.iter().map(|x| x.as_str().ok_or_else(|| anyhow!("condition list items must be strings"))).collect::<Result<_>>()?
        }
        _ => bail!("condition must be a string or a list of strings"),
    };
    let mut alts = Vec::new();
    for e in exprs {
        if e.contains('|') {
            bail!("aggregation in condition '{e}' is not supported");
        }
        let toks = tokenize(e)?;
        let mut p = CondParser { toks: &toks, pos: 0, named: &named };
        let n = p.or()?;
        ensure!(p.pos == toks.len(), "unexpected '{}' in condition '{e}'", toks[p.pos]);
        alts.push(n);
    }
    Ok(Node::Any(alts).simplify())
}

fn tokenize(s: &str) -> Result<Vec<String>> {
    let mut out = Vec::new();
    let mut cur = String::new();
    for c in s.chars() {
        if c == '(' || c == ')' || c.is_whitespace() {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
            if !c.is_whitespace() {
                out.push(c.to_string());
            }
        } else {
            cur.push(c);
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    ensure!(!out.is_empty(), "empty condition");
    Ok(out)
}

struct CondParser<'a> {
    toks: &'a [String],
    pos: usize,
    named: &'a [(String, Node)],
}

impl CondParser<'_> {
    fn peek(&self) -> Option<&str> {
        self.toks.get(self.pos).map(String::as_str)
    }

    fn is(&self, kw: &str) -> bool {
        self.peek().is_some_and(|t| t.eq_ignore_ascii_case(kw))
    }

    fn next(&mut self) -> Result<String> {
        let t = self.toks.get(self.pos).cloned().ok_or_else(|| anyhow!("condition ends early"))?;
        self.pos += 1;
        Ok(t)
    }

    fn or(&mut self) -> Result<Node> {
        let mut v = vec![self.and()?];
        while self.is("or") {
            self.pos += 1;
            v.push(self.and()?);
        }
        Ok(Node::Any(v))
    }

    fn and(&mut self) -> Result<Node> {
        let mut v = vec![self.not()?];
        while self.is("and") {
            self.pos += 1;
            v.push(self.not()?);
        }
        Ok(Node::All(v))
    }

    fn not(&mut self) -> Result<Node> {
        if self.is("not") {
            self.pos += 1;
            return Ok(Node::Not(Box::new(self.not()?)));
        }
        self.primary()
    }

    fn primary(&mut self) -> Result<Node> {
        let t = self.next()?;
        if t == "(" {
            let n = self.or()?;
            ensure!(self.next()? == ")", "unbalanced parentheses in condition");
            return Ok(n);
        }
        if self.is("of") {
            self.pos += 1;
            let pat = self.next()?;
            let hits: Vec<Node> = self
                .named
                .iter()
                .filter(|(n, _)| if pat == "them" { !n.starts_with('_') } else { ident_glob(&pat, n) })
                .map(|(_, node)| node.clone())
                .collect();
            ensure!(!hits.is_empty(), "'{t} of {pat}' matches no search identifier");
            return match t.to_ascii_lowercase().as_str() {
                "1" | "any" => Ok(Node::Any(hits)),
                "all" => Ok(Node::All(hits)),
                n => bail!("quantifier '{n} of' is not supported (only 1 of, any of, all of)"),
            };
        }
        for kw in ["and", "or", "not", ")", "near"] {
            ensure!(!t.eq_ignore_ascii_case(kw), "unexpected '{t}' in condition");
        }
        self.named
            .iter()
            .find(|(n, _)| *n == t)
            .map(|(_, n)| n.clone())
            .ok_or_else(|| anyhow!("condition names undefined search identifier '{t}'"))
    }
}

fn ident_glob(pat: &str, name: &str) -> bool {
    match pat.split_once('*') {
        None => pat == name,
        Some((head, rest)) => {
            let Some(tail) = name.strip_prefix(head) else { return false };
            (0..=tail.len()).any(|i| tail.is_char_boundary(i) && ident_glob(rest, &tail[i..]))
        }
    }
}

fn search(name: &str, v: &Y, cat: Cat, opts: &Opts) -> Result<Node> {
    match v {
        Y::Mapping(m) => selection(m, cat, opts),
        Y::Sequence(items) if !items.is_empty() && items.iter().all(Y::is_mapping) => {
            Ok(Node::Any(items.iter().map(|i| selection(i.as_mapping().unwrap(), cat, opts)).collect::<Result<_>>()?))
        }
        Y::Sequence(_) => bail!("keyword search '{name}' (values with no field) is not supported"),
        _ => bail!("search identifier '{name}' must be a mapping or a list of mappings"),
    }
}

fn selection(m: &Mapping, cat: Cat, opts: &Opts) -> Result<Node> {
    ensure!(!m.is_empty(), "empty selection");
    let mut parts = Vec::new();
    for (k, v) in m {
        let k = k.as_str().ok_or_else(|| anyhow!("field names must be strings"))?;
        parts.push(field_cond(k, v, cat, opts)?);
    }
    Ok(Node::All(parts))
}

fn map_field(f: &str, cat: Cat) -> Result<&'static str> {
    let exec = cat == Cat::Exec;
    Ok(match (f, cat) {
        ("Image", _) => "proc.path",
        ("CommandLine", _) if exec => "cmdline",
        ("ParentImage", _) if exec => "parent.path",
        ("ParentCommandLine", _) if exec => "parent.cmdline",
        ("CurrentDirectory", _) if exec => "cwd",
        ("TargetFilename", Cat::FileEvent | Cat::FileDelete) => "path",
        ("TargetFilename", Cat::FileRename) => "to",
        ("SourceFilename", Cat::FileRename) => "from",
        ("User", _) => bail!("unsupported field 'User': Nightjar records the numeric uid, not a user name"),
        ("OriginalFileName", _) => {
            bail!("unsupported field 'OriginalFileName': it is PE version metadata; macOS and Linux binaries have no equivalent")
        }
        ("ProcessId" | "ParentProcessId", _) => bail!("unsupported field '{f}': rules cannot match on pid"),
        (_, _) => bail!("unsupported field '{f}' for this category"),
    })
}

fn is_path_field(f: &str) -> bool {
    matches!(f, "proc.path" | "parent.path" | "path" | "from" | "to" | "cwd")
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Part {
    Lit(char),
    Star,
    Quest,
}

/// Sigma escaping: a backslash escapes `*`, `?` or another backslash, and is literal otherwise.
fn parse_value(s: &str) -> Vec<Part> {
    let mut out = Vec::new();
    let mut it = s.chars().peekable();
    while let Some(c) = it.next() {
        match c {
            '\\' if matches!(it.peek(), Some('*' | '?' | '\\')) => out.push(Part::Lit(it.next().unwrap())),
            '*' => out.push(Part::Star),
            '?' => out.push(Part::Quest),
            c => out.push(Part::Lit(c)),
        }
    }
    out
}

fn literal(parts: &[Part]) -> Option<String> {
    parts.iter().map(|p| if let Part::Lit(c) = p { Some(*c) } else { None }).collect()
}

enum Transform {
    Windash,
    Base64,
    Base64Offset,
}

fn field_cond(key: &str, v: &Y, cat: Cat, opts: &Opts) -> Result<Node> {
    let mut it = key.split('|');
    let sigma_field = it.next().unwrap();
    let field = map_field(sigma_field, cat)?;
    let mut op: Option<Op> = None;
    let mut all = false;
    let mut cased = false;
    let mut exists = false;
    let mut re_flags = String::new();
    let mut transforms = Vec::new();
    for md in it {
        let set = |op: &mut Option<Op>, o: Op| -> Result<()> {
            ensure!(op.is_none(), "conflicting modifiers on '{key}'");
            *op = Some(o);
            Ok(())
        };
        match md {
            "contains" => set(&mut op, Op::Contains)?,
            "startswith" => set(&mut op, Op::StartsWith)?,
            "endswith" => set(&mut op, Op::EndsWith)?,
            "re" => set(&mut op, Op::Re)?,
            "i" | "m" | "s" if op == Some(Op::Re) => re_flags.push_str(md),
            "all" => all = true,
            "cased" => cased = true,
            "exists" => exists = true,
            "windash" => transforms.push(Transform::Windash),
            "base64" => transforms.push(Transform::Base64),
            "base64offset" => transforms.push(Transform::Base64Offset),
            other => bail!("unsupported modifier '{other}' on {sigma_field}"),
        }
    }

    if exists {
        ensure!(op.is_none() && transforms.is_empty() && !all && !cased, "exists cannot be combined with other modifiers on '{key}'");
        let b = v.as_bool().ok_or_else(|| anyhow!("exists takes true or false on '{key}'"))?;
        return Ok(Node::Exists(field.into(), b));
    }

    let raw: Vec<&Y> = match v {
        Y::Sequence(s) => {
            ensure!(!s.is_empty(), "empty value list on '{key}'");
            s.iter().collect()
        }
        other => vec![other],
    };

    let mut per_value: Vec<Vec<Node>> = Vec::new();
    for r in raw {
        let s = match r {
            Y::Null => {
                ensure!(op.is_none() && transforms.is_empty() && !cased, "null cannot be combined with modifiers on '{key}'");
                per_value.push(vec![Node::Exists(field.into(), false)]);
                continue;
            }
            Y::String(s) => s.clone(),
            Y::Number(n) => n.to_string(),
            Y::Bool(b) => b.to_string(),
            _ => bail!("unsupported value type on '{key}'"),
        };
        if op == Some(Op::Re) {
            ensure!(transforms.is_empty() && !cased, "re cannot be combined with value transforms on '{key}'");
            let on: String = re_flags.chars().filter(|c| *c != 'i').collect();
            let pat = if re_flags.contains('i') { format!("(?i{on}){s}") } else { format!("(?{on}-i){s}") };
            if let Err(e) = RegexBuilder::new(&pat).case_insensitive(true).build() {
                let first = e.to_string().lines().last().unwrap_or_default().trim().to_string();
                bail!("unsupported regex syntax on '{key}' (Rust regex has no lookaround or backreferences): {first}");
            }
            per_value.push(vec![cond(field, Op::Re, pat)]);
            continue;
        }
        let mut alts = vec![parse_value(&s)];
        for t in &transforms {
            alts = match t {
                Transform::Windash => alts.iter().map(|a| windash(a)).collect::<Result<Vec<_>>>()?.concat(),
                Transform::Base64 | Transform::Base64Offset => {
                    let offset = matches!(t, Transform::Base64Offset);
                    ensure!(!offset || op == Some(Op::Contains), "base64offset needs the contains modifier on '{key}'");
                    let mut next = Vec::new();
                    for a in &alts {
                        let lit = literal(a).ok_or_else(|| anyhow!("wildcards cannot be base64 encoded on '{key}'"))?;
                        let enc = if offset { base64_offsets(lit.as_bytes()) } else { vec![base64(lit.as_bytes())] };
                        next.extend(enc.into_iter().map(|e| e.chars().map(Part::Lit).collect::<Vec<_>>()));
                    }
                    next
                }
            };
        }
        let op = op.unwrap_or(Op::Eq);
        if opts.private_paths && is_path_field(field) && matches!(op, Op::Eq | Op::StartsWith) {
            let extra: Vec<Vec<Part>> = alts
                .iter()
                .filter(|a| private_alias(a))
                .map(|a| "/private".chars().map(Part::Lit).chain(a.iter().copied()).collect())
                .collect();
            alts.extend(extra);
        }
        per_value.push(alts.iter().map(|a| to_cond(field, op, a, cased)).collect());
    }

    if all && per_value.iter().any(|alts| alts.len() > 1) {
        return Ok(Node::All(per_value.into_iter().map(|a| group(a, false)).collect()));
    }
    Ok(group(per_value.concat(), all))
}

fn cond(field: &str, op: Op, v: String) -> Node {
    Node::Cond { field: field.into(), op, values: vec![v], all: false }
}

/// Merges single-value conditions that share an operator into one Nightjar condition.
fn group(nodes: Vec<Node>, all: bool) -> Node {
    let mut out: Vec<Node> = Vec::new();
    for n in nodes {
        if let Node::Cond { field, op, values, .. } = &n
            && let Some(Node::Cond { values: into, .. }) =
                out.iter_mut().find(|o| matches!(o, Node::Cond { field: f, op: p, .. } if f == field && p == op))
        {
            into.extend(values.iter().cloned());
            continue;
        }
        out.push(n);
    }
    for o in &mut out {
        if let Node::Cond { all: a, values, .. } = o {
            *a = all && values.len() > 1;
        }
    }
    if all { Node::All(out) } else { Node::Any(out) }.simplify()
}

fn to_cond(field: &str, op: Op, parts: &[Part], cased: bool) -> Node {
    if !cased
        && let Some(lit) = literal(parts)
        && !lit.starts_with('$')
    {
        return cond(field, op, lit);
    }
    let mut body = String::new();
    for p in parts {
        match p {
            Part::Lit(c) => body.push_str(&regex::escape(&c.to_string())),
            Part::Star => body.push_str(".*"),
            Part::Quest => body.push('.'),
        }
    }
    let (pre, post) = match op {
        Op::Eq => ("^", "$"),
        Op::StartsWith => ("^", ""),
        Op::EndsWith => ("", "$"),
        _ => ("", ""),
    };
    let flags = if cased { "(?s-i)" } else { "(?s)" };
    cond(field, Op::Re, format!("{flags}{pre}{body}{post}"))
}

fn private_alias(parts: &[Part]) -> bool {
    let Some(head): Option<String> = parts.iter().take(5).map(|p| if let Part::Lit(c) = p { Some(*c) } else { None }).collect() else {
        return false;
    };
    ["/tmp", "/var", "/etc"].iter().any(|d| head == *d || head == format!("{d}/"))
}

const DASHES: [char; 5] = ['-', '/', '\u{2013}', '\u{2014}', '\u{2015}'];

/// Every combination of dash characters at each `-` or `/` that starts a word, as pySigma does.
fn windash(parts: &[Part]) -> Result<Vec<Vec<Part>>> {
    let is_word = |p: Option<&Part>| matches!(p, Some(Part::Lit(c)) if c.is_alphanumeric() || *c == '_');
    let slots: Vec<usize> = (0..parts.len())
        .filter(|&i| {
            matches!(parts[i], Part::Lit('-' | '/'))
                && !is_word(i.checked_sub(1).and_then(|j| parts.get(j)))
                && is_word(parts.get(i + 1))
        })
        .collect();
    ensure!(slots.len() <= 3, "windash would expand to {} variants", DASHES.len().pow(slots.len() as u32));
    let mut out = vec![parts.to_vec()];
    for &i in &slots {
        out = out
            .into_iter()
            .flat_map(|v| {
                DASHES.iter().map(move |d| {
                    let mut v = v.clone();
                    v[i] = Part::Lit(*d);
                    v
                })
            })
            .collect();
    }
    Ok(out)
}

fn base64(b: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::new();
    for ch in b.chunks(3) {
        let n = (ch[0] as u32) << 16 | (*ch.get(1).unwrap_or(&0) as u32) << 8 | *ch.get(2).unwrap_or(&0) as u32;
        for i in 0..4 {
            if i <= ch.len() {
                s.push(A[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                s.push('=');
            }
        }
    }
    s
}

/// The three encodings of a value at byte offsets 0, 1 and 2, trimmed to the characters that do
/// not depend on the surrounding bytes (pySigma's base64offset).
fn base64_offsets(v: &[u8]) -> Vec<String> {
    let start = [0usize, 2, 3];
    let end_trim = [0usize, 3, 2];
    (0..3)
        .map(|i| {
            let mut buf = vec![b' '; i];
            buf.extend_from_slice(v);
            let enc = base64(&buf);
            let cut = end_trim[(v.len() + i) % 3];
            enc[start[i]..enc.len() - cut].to_string()
        })
        .collect()
}
