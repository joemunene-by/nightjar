//! Platform-neutral telemetry schema shared by the agent, server and detection engine.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Identifies one process image. On macOS this is pid plus pidversion, which changes on
/// every exec; on Linux it is pid plus the boot-relative start time. Two images never
/// share a key on the same host, even after pid reuse.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ProcKey(pub String);

impl ProcKey {
    pub fn new(pid: i32, version: u64) -> Self {
        Self(format!("{pid}.{version}"))
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Process {
    pub key: ProcKey,
    pub pid: i32,
    pub ppid: i32,
    pub parent: Option<ProcKey>,
    /// The process macOS holds responsible (the app behind an XPC helper). None on Linux.
    pub responsible: Option<ProcKey>,
    pub path: String,
    pub uid: u32,
    pub euid: u32,
    pub start_time: Option<DateTime<Utc>>,
    pub tty: Option<String>,
    pub signing: Signing,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Signing {
    pub signing_id: Option<String>,
    pub team_id: Option<String>,
    pub platform_binary: bool,
    pub cdhash: Option<String>,
    /// Ad hoc signatures carry no identity; every locally compiled arm64 binary has one.
    #[serde(default)]
    pub adhoc: bool,
}

impl Signing {
    pub fn is_unsigned(&self) -> bool {
        self.adhoc || (self.signing_id.is_none() && self.cdhash.is_none())
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Event {
    pub host: String,
    pub seq: u64,
    pub time: DateTime<Utc>,
    /// The process that caused the event.
    pub actor: Process,
    #[serde(flatten)]
    pub body: Body,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Body {
    Exec {
        target: Process,
        args: Vec<String>,
        cwd: Option<String>,
        script: Option<String>,
    },
    Fork {
        child: Process,
    },
    /// `status` is the exit code when the process returned normally; `signal` is set instead
    /// when a signal killed it.
    Exit {
        status: i32,
        signal: Option<i32>,
    },
    FileCreate {
        path: String,
    },
    FileWrite {
        path: String,
    },
    FileRename {
        from: String,
        to: String,
    },
    FileDelete {
        path: String,
    },
    Signal {
        target: Process,
        signal: i32,
    },
    /// One process obtained a handle to another's task port or memory (debugger, injector).
    ProcessAccess {
        target: Process,
        access: String,
    },
    RemoteThread {
        target: Process,
    },
    Persistence {
        mechanism: String,
        item: String,
        program: Option<String>,
    },
    Auth {
        method: String,
        user: Option<String>,
        success: bool,
    },
    PrivilegeChange {
        method: String,
        from_user: Option<String>,
        to_user: Option<String>,
        success: bool,
    },
    Network {
        protocol: String,
        local: String,
        remote: String,
        direction: Direction,
    },
    Other {
        name: String,
        detail: serde_json::Value,
    },
}

/// What an agent posts to the server. `session` is fresh per agent start, so (host, session,
/// seq) identifies an event even though `seq` restarts at zero.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Batch {
    pub host: String,
    pub session: String,
    pub os: String,
    pub agent_version: String,
    pub events: Vec<Event>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IngestReply {
    pub accepted: usize,
    pub duplicates: usize,
    pub alerts: usize,
    /// Response actions queued for this host, delivered on the reply to its next batch.
    #[serde(default)]
    pub actions: Vec<Action>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum Action {
    /// `start_time` is the process start Endpoint Security reported for `key`; the agent
    /// checks it and the live pidversion so a reused pid is never signalled.
    KillProcess {
        id: i64,
        pid: i32,
        key: ProcKey,
        #[serde(default)]
        start_time: Option<DateTime<Utc>>,
    },
    QuarantineFile {
        id: i64,
        path: String,
    },
    /// `allow` lists extra addresses to keep reachable besides loopback and the server.
    IsolateHost {
        id: i64,
        #[serde(default)]
        allow: Vec<String>,
    },
    ReleaseHost {
        id: i64,
    },
    /// Puts a quarantined file back where it came from. `quarantine` is the id of the
    /// quarantine action; the agent restores only a held file recorded as taken from `path`.
    RestoreFile {
        id: i64,
        quarantine: i64,
        sha256: String,
        path: String,
    },
}

impl Action {
    pub fn id(&self) -> i64 {
        match self {
            Action::KillProcess { id, .. }
            | Action::QuarantineFile { id, .. }
            | Action::IsolateHost { id, .. }
            | Action::ReleaseHost { id }
            | Action::RestoreFile { id, .. } => *id,
        }
    }

    pub fn name(&self) -> &'static str {
        match self {
            Action::KillProcess { .. } => "kill_process",
            Action::QuarantineFile { .. } => "quarantine_file",
            Action::IsolateHost { .. } => "isolate_host",
            Action::ReleaseHost { .. } => "release_host",
            Action::RestoreFile { .. } => "restore_file",
        }
    }
}

/// What the agent posts to /api/v1/actions/{id}/result after running an action.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ActionResult {
    pub ok: bool,
    pub message: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    Outbound,
    Inbound,
    Listen,
}

impl Body {
    pub fn kind(&self) -> &'static str {
        match self {
            Body::Exec { .. } => "exec",
            Body::Fork { .. } => "fork",
            Body::Exit { .. } => "exit",
            Body::FileCreate { .. } => "file_create",
            Body::FileWrite { .. } => "file_write",
            Body::FileRename { .. } => "file_rename",
            Body::FileDelete { .. } => "file_delete",
            Body::Signal { .. } => "signal",
            Body::ProcessAccess { .. } => "process_access",
            Body::RemoteThread { .. } => "remote_thread",
            Body::Persistence { .. } => "persistence",
            Body::Auth { .. } => "auth",
            Body::PrivilegeChange { .. } => "privilege_change",
            Body::Network { .. } => "network",
            Body::Other { .. } => "other",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn proc(pid: i32, ver: u64, path: &str) -> Process {
        Process {
            key: ProcKey::new(pid, ver),
            pid,
            ppid: 1,
            parent: Some(ProcKey::new(1, 1)),
            responsible: None,
            path: path.into(),
            uid: 501,
            euid: 501,
            start_time: None,
            tty: None,
            signing: Signing::default(),
        }
    }

    #[test]
    fn event_round_trips_with_flat_kind_tag() {
        let ev = Event {
            host: "h".into(),
            seq: 7,
            time: DateTime::from_timestamp(1_700_000_000, 0).unwrap(),
            actor: proc(10, 3, "/bin/zsh"),
            body: Body::Exec {
                target: proc(10, 4, "/usr/bin/curl"),
                args: vec!["curl".into(), "-s".into()],
                cwd: Some("/tmp".into()),
                script: None,
            },
        };
        let json = serde_json::to_value(&ev).unwrap();
        assert_eq!(json["kind"], "exec");
        assert_eq!(json["target"]["key"], "10.4");
        let back: Event = serde_json::from_value(json).unwrap();
        assert_eq!(back, ev);
    }

    #[test]
    fn action_is_tagged_and_start_time_optional() {
        let a: Action = serde_json::from_str(r#"{"action":"kill_process","id":3,"pid":42,"key":"42.7"}"#).unwrap();
        assert_eq!(a, Action::KillProcess { id: 3, pid: 42, key: ProcKey::new(42, 7), start_time: None });
        assert_eq!((a.id(), a.name()), (3, "kill_process"));
        let iso = serde_json::to_value(Action::IsolateHost { id: 1, allow: vec![] }).unwrap();
        assert_eq!(iso["action"], "isolate_host");
    }

    #[test]
    fn unsigned_means_no_identity_at_all() {
        let mut s = Signing::default();
        assert!(s.is_unsigned());
        s.cdhash = Some("ab".into());
        assert!(!s.is_unsigned());
        s.adhoc = true;
        assert!(s.is_unsigned(), "ad hoc is treated as unsigned");
    }
}
