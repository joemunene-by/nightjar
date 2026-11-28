use nightjar_proto::{Body, Direction, Event, Process};

/// What the engine knows about a process image beyond what one event carries.
#[derive(Debug, Clone, PartialEq)]
pub struct ProcInfo {
    pub key: String,
    pub parent: Option<String>,
    pub path: String,
    pub args: Vec<String>,
    pub signing_id: Option<String>,
    pub team_id: Option<String>,
    pub platform: bool,
    pub unsigned: bool,
    pub uid: u32,
}

impl ProcInfo {
    pub fn from_process(p: &Process, args: Vec<String>) -> Self {
        Self {
            key: p.key.0.clone(),
            parent: p.parent.as_ref().map(|k| k.0.clone()),
            path: p.path.clone(),
            args,
            signing_id: p.signing.signing_id.clone(),
            team_id: p.signing.team_id.clone(),
            platform: p.signing.platform_binary,
            unsigned: p.signing.is_unsigned(),
            uid: p.uid,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum Val {
    S(String),
    N(i64),
    B(bool),
}

impl Val {
    pub fn as_text(&self) -> String {
        match self {
            Val::S(s) => s.clone(),
            Val::N(n) => n.to_string(),
            Val::B(b) => b.to_string(),
        }
    }
}

/// An event plus the lineage of the process it is about.
pub struct Ctx<'a> {
    pub ev: &'a Event,
    /// The process the event is about: the new image for exec, the actor otherwise.
    pub subject: ProcInfo,
    pub actor: ProcInfo,
    pub parent: Option<ProcInfo>,
    pub ancestors: Vec<ProcInfo>,
}

/// /tmp, /var and /etc are symlinks into /private on macOS; events report the real path while
/// command lines usually use the short one.
pub fn canon(p: &str) -> String {
    for short in ["/tmp", "/var", "/etc"] {
        let long = format!("/private{short}");
        if p == long || p.starts_with(&format!("{long}/")) {
            return p["/private".len()..].to_string();
        }
    }
    p.to_string()
}

fn resolve(arg: &str, cwd: Option<&str>) -> Option<String> {
    if arg.starts_with('/') {
        return Some(canon(arg));
    }
    let cwd = cwd?;
    if arg.starts_with('-') || arg.is_empty() {
        return None;
    }
    let rel = arg.trim_start_matches("./");
    Some(canon(&format!("{}/{}", cwd.trim_end_matches('/'), rel)))
}

pub fn basename(p: &str) -> &str {
    p.rsplit('/').next().unwrap_or(p)
}

fn proc_field(p: &ProcInfo, f: &str) -> Vec<Val> {
    let s = |v: &Option<String>| v.iter().map(|x| Val::S(x.clone())).collect();
    match f {
        "path" => vec![Val::S(p.path.clone())],
        "name" => vec![Val::S(basename(&p.path).to_string())],
        "key" => vec![Val::S(p.key.clone())],
        "cmdline" => {
            if p.args.is_empty() {
                vec![]
            } else {
                vec![Val::S(p.args.join(" "))]
            }
        }
        "args" => p.args.iter().map(|a| Val::S(a.clone())).collect(),
        "signing_id" => s(&p.signing_id),
        "team_id" => s(&p.team_id),
        "platform" => vec![Val::B(p.platform)],
        "unsigned" => vec![Val::B(p.unsigned)],
        "uid" => vec![Val::N(p.uid as i64)],
        _ => vec![],
    }
}

impl Ctx<'_> {
    pub fn field(&self, name: &str) -> Vec<Val> {
        if let Some((head, rest)) = name.split_once('.') {
            return match head {
                "proc" => proc_field(&self.subject, rest),
                "actor" => proc_field(&self.actor, rest),
                "parent" => self.parent.as_ref().map(|p| proc_field(p, rest)).unwrap_or_default(),
                "ancestors" => self.ancestors.iter().flat_map(|a| proc_field(a, rest)).collect(),
                "target" => match target(&self.ev.body) {
                    Some(_) if matches!(self.ev.body, Body::Exec { .. }) => proc_field(&self.subject, rest),
                    Some(t) => proc_field(&ProcInfo::from_process(t, vec![]), rest),
                    None => vec![],
                },
                _ => vec![],
            };
        }
        let s = |x: &str| vec![Val::S(x.to_string())];
        let o = |x: &Option<String>| x.iter().map(|v| Val::S(v.clone())).collect::<Vec<_>>();
        match (name, &self.ev.body) {
            ("kind", b) => s(b.kind()),
            ("host", _) => s(&self.ev.host),
            ("cmdline", Body::Exec { args, .. }) => s(&args.join(" ")),
            ("args", Body::Exec { args, .. }) => args.iter().map(|a| Val::S(a.clone())).collect(),
            ("argpaths", Body::Exec { args, cwd, .. }) => {
                args.iter().skip(1).filter_map(|a| resolve(a, cwd.as_deref())).map(Val::S).collect()
            }
            ("argv0", Body::Exec { args, .. }) => args.first().map(|a| s(basename(a))).unwrap_or_default(),
            ("argc", Body::Exec { args, .. }) => vec![Val::N(args.len() as i64)],
            ("cwd", Body::Exec { cwd, .. }) => o(cwd),
            ("script", Body::Exec { script, .. }) => o(script),
            ("path", Body::FileCreate { path } | Body::FileWrite { path } | Body::FileDelete { path }) => s(path),
            ("path", Body::FileRename { to, .. }) => s(to),
            ("path", Body::Exec { target, .. }) => s(&target.path),
            ("path", Body::Persistence { item, .. }) => s(item),
            ("from", Body::FileRename { from, .. }) => s(from),
            ("to", Body::FileRename { to, .. }) => s(to),
            ("extension", Body::FileCreate { path } | Body::FileWrite { path } | Body::FileDelete { path })
            | ("extension", Body::FileRename { to: path, .. }) => {
                basename(path).rsplit_once('.').map(|(_, e)| s(&e.to_ascii_lowercase())).unwrap_or_default()
            }
            ("signal", Body::Signal { signal, .. }) => vec![Val::N(*signal as i64)],
            ("access", Body::ProcessAccess { access, .. }) => s(access),
            ("mechanism", Body::Persistence { mechanism, .. }) => s(mechanism),
            ("item", Body::Persistence { item, .. }) => s(item),
            ("program", Body::Persistence { program, .. }) => o(program),
            ("method", Body::Auth { method, .. } | Body::PrivilegeChange { method, .. }) => s(method),
            ("user", Body::Auth { user, .. }) => o(user),
            ("from_user", Body::PrivilegeChange { from_user, .. }) => o(from_user),
            ("to_user", Body::PrivilegeChange { to_user, .. }) => o(to_user),
            ("success", Body::Auth { success, .. } | Body::PrivilegeChange { success, .. }) => vec![Val::B(*success)],
            ("status", Body::Exit { status, .. }) => vec![Val::N(*status as i64)],
            ("remote", Body::Network { remote, .. }) => s(remote),
            ("protocol", Body::Network { protocol, .. }) => s(protocol),
            ("remote_ip", Body::Network { remote, .. }) => split_addr(remote).map(|(ip, _)| s(ip)).unwrap_or_default(),
            ("remote_port", Body::Network { remote, .. }) => split_addr(remote).map(|(_, p)| vec![Val::N(p)]).unwrap_or_default(),
            ("local_ip", Body::Network { local, .. }) => split_addr(local).map(|(ip, _)| s(ip)).unwrap_or_default(),
            ("local_port", Body::Network { local, .. }) => split_addr(local).map(|(_, p)| vec![Val::N(p)]).unwrap_or_default(),
            ("direction", Body::Network { direction, .. }) => s(match direction {
                Direction::Outbound => "outbound",
                Direction::Inbound => "inbound",
                Direction::Listen => "listen",
            }),
            ("name", Body::Other { name, .. }) => s(name),
            (f, Body::Other { detail, .. }) if f.starts_with("detail.") => {
                let mut v = detail;
                for part in f["detail.".len()..].split('.') {
                    v = &v[part];
                }
                match v {
                    serde_json::Value::String(x) => s(x),
                    serde_json::Value::Number(n) => n.as_i64().map(|n| vec![Val::N(n)]).unwrap_or_default(),
                    serde_json::Value::Bool(b) => vec![Val::B(*b)],
                    _ => vec![],
                }
            }
            _ => vec![],
        }
    }
}

/// Splits `1.2.3.4:80` or `[::1]:80`; a listener's empty remote yields nothing.
fn split_addr(a: &str) -> Option<(&str, i64)> {
    let (ip, port) = a.rsplit_once(':')?;
    let ip = ip.strip_prefix('[').and_then(|i| i.strip_suffix(']')).unwrap_or(ip);
    Some((ip, port.parse().ok()?))
}

pub fn target(b: &Body) -> Option<&Process> {
    match b {
        Body::Exec { target, .. }
        | Body::Signal { target, .. }
        | Body::ProcessAccess { target, .. }
        | Body::RemoteThread { target, .. } => Some(target),
        Body::Fork { child } => Some(child),
        _ => None,
    }
}
