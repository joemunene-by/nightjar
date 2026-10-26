//! Maps Apple's `eslogger` JSON (Endpoint Security, message version 7+) into the shared schema.
//!
//! `eslogger` ships with macOS 13+, is signed by Apple with the Endpoint Security entitlement,
//! and only needs root plus Full Disk Access for the terminal. That lets the agent use the same
//! kernel feed as commercial EDRs without its own Apple-granted entitlement.

use chrono::{DateTime, Utc};
use nightjar_proto::{Body, Event, ProcKey, Process, Signing};
use serde_json::Value;

const CS_ADHOC: u64 = 0x2;

pub const DEFAULT_EVENTS: &[&str] = &[
    "exec",
    "fork",
    "exit",
    "create",
    "rename",
    "unlink",
    "close",
    "signal",
    "get_task",
    "remote_thread_create",
    "btm_launch_item_add",
    "sudo",
    "su",
    "authentication",
    "openssh_login",
    "login_login",
    "tcc_modify",
    "xp_malware_detected",
    "kextload",
    "cs_invalidated",
];

/// Translates one eslogger line. Returns `Ok(None)` for records that carry nothing worth
/// shipping (a close without modification, for example).
pub fn parse_line(line: &str, host: &str, seq: u64) -> Result<Option<Event>, String> {
    let v: Value = serde_json::from_str(line).map_err(|e| format!("bad json: {e}"))?;
    parse(&v, host, seq)
}

pub fn parse(v: &Value, host: &str, seq: u64) -> Result<Option<Event>, String> {
    let actor = process(&v["process"]).ok_or("record has no process")?;
    let time = v["time"]
        .as_str()
        .and_then(|t| DateTime::parse_from_rfc3339(t).ok())
        .map(|t| t.with_timezone(&Utc))
        .ok_or("record has no time")?;
    let (name, e) = v["event"].as_object().and_then(|o| o.iter().next()).ok_or("record has no event")?;

    let body = match name.as_str() {
        "exec" => Body::Exec {
            target: process(&e["target"]).ok_or("exec without target")?,
            args: strings(&e["args"]),
            cwd: file_path(&e["cwd"]),
            script: file_path(&e["script"]),
        },
        "fork" => Body::Fork { child: process(&e["child"]).ok_or("fork without child")? },
        "exit" => {
            let (status, signal) = wait_status(e["stat"].as_i64().unwrap_or(0) as i32);
            Body::Exit { status, signal }
        }
        "create" => Body::FileCreate { path: destination(&e["destination"]).ok_or("create without path")? },
        "close" => {
            if e["modified"].as_bool() != Some(true) {
                return Ok(None);
            }
            Body::FileWrite { path: file_path(&e["target"]).ok_or("close without target")? }
        }
        "rename" => Body::FileRename {
            from: file_path(&e["source"]).ok_or("rename without source")?,
            to: destination(&e["destination"]).ok_or("rename without destination")?,
        },
        "unlink" => Body::FileDelete { path: file_path(&e["target"]).ok_or("unlink without target")? },
        "signal" => Body::Signal {
            target: process(&e["target"]).ok_or("signal without target")?,
            signal: e["sig"].as_i64().unwrap_or(0) as i32,
        },
        "get_task" => Body::ProcessAccess {
            target: process(&e["target"]).ok_or("get_task without target")?,
            access: match e["type"].as_i64() {
                Some(0) => "task_for_pid",
                Some(1) => "expose_task",
                Some(2) => "identity_token",
                _ => "task",
            }
            .into(),
        },
        "remote_thread_create" => Body::RemoteThread { target: process(&e["target"]).ok_or("remote thread without target")? },
        "btm_launch_item_add" => Body::Persistence {
            mechanism: match e["item"]["item_type"].as_i64() {
                Some(0) => "user_item",
                Some(1) => "app",
                Some(2) => "login_item",
                Some(3) => "launch_agent",
                Some(4) => "launch_daemon",
                _ => "background_item",
            }
            .into(),
            item: e["item"]["item_url"].as_str().unwrap_or_default().to_string(),
            program: e["executable_path"].as_str().map(str::to_string),
        },
        "sudo" => Body::PrivilegeChange {
            method: "sudo".into(),
            from_user: e["from_username"].as_str().map(str::to_string),
            to_user: e["to_username"].as_str().map(str::to_string),
            success: e["success"].as_bool().unwrap_or(false),
        },
        "su" => Body::PrivilegeChange {
            method: "su".into(),
            from_user: e["from_username"].as_str().map(str::to_string),
            to_user: e["to_username"].as_str().map(str::to_string),
            success: e["success"].as_bool().unwrap_or(false),
        },
        "authentication" => Body::Auth {
            method: match e["type"].as_i64() {
                Some(0) => "directory",
                Some(1) => "touch_id",
                Some(2) => "token",
                Some(3) => "auto_unlock",
                _ => "unknown",
            }
            .into(),
            user: e["data"]["od"]["record_name"].as_str().map(str::to_string),
            success: e["success"].as_bool().unwrap_or(false),
        },
        "openssh_login" | "login_login" => Body::Auth {
            method: if name == "openssh_login" { "ssh" } else { "login" }.into(),
            user: e["username"].as_str().map(str::to_string),
            success: e["success"].as_bool().unwrap_or(false),
        },
        other => Body::Other { name: other.to_string(), detail: compact(e) },
    };

    Ok(Some(Event { host: host.to_string(), seq, time, actor, body }))
}

/// Endpoint Security reports the raw wait(2) status word.
fn wait_status(w: i32) -> (i32, Option<i32>) {
    let sig = w & 0x7f;
    if sig == 0 { ((w >> 8) & 0xff, None) } else { (128 + sig, Some(sig)) }
}

fn token_key(t: &Value) -> Option<ProcKey> {
    let pid = t["pid"].as_i64()?;
    if pid <= 0 {
        return None;
    }
    Some(ProcKey::new(pid as i32, t["pidversion"].as_u64()?))
}

fn process(p: &Value) -> Option<Process> {
    let tok = &p["audit_token"];
    let pid = tok["pid"].as_i64()? as i32;
    let key = ProcKey::new(pid, tok["pidversion"].as_u64()?);
    Some(Process {
        responsible: token_key(&p["responsible_audit_token"]).filter(|r| *r != key),
        key,
        pid,
        ppid: p["ppid"].as_i64().unwrap_or(0) as i32,
        parent: token_key(&p["parent_audit_token"]),
        path: p["executable"]["path"].as_str()?.to_string(),
        uid: tok["ruid"].as_u64().unwrap_or(0) as u32,
        euid: tok["euid"].as_u64().unwrap_or(0) as u32,
        start_time: p["start_time"].as_str().and_then(|t| DateTime::parse_from_rfc3339(t).ok()).map(|t| t.with_timezone(&Utc)),
        tty: file_path(&p["tty"]),
        signing: Signing {
            signing_id: p["signing_id"].as_str().map(str::to_string),
            team_id: p["team_id"].as_str().map(str::to_string),
            platform_binary: p["is_platform_binary"].as_bool().unwrap_or(false),
            cdhash: p["cdhash"].as_str().filter(|h| !h.chars().all(|c| c == '0')).map(str::to_string),
            adhoc: p["codesigning_flags"].as_u64().is_some_and(|f| f & CS_ADHOC != 0),
        },
    })
}

fn file_path(f: &Value) -> Option<String> {
    f["path"].as_str().map(str::to_string)
}

fn destination(d: &Value) -> Option<String> {
    if let Some(p) = file_path(&d["existing_file"]) {
        return Some(p);
    }
    let dir = file_path(&d["new_path"]["dir"])?;
    let name = d["new_path"]["filename"].as_str()?;
    Some(format!("{}/{}", dir.trim_end_matches('/'), name))
}

fn strings(v: &Value) -> Vec<String> {
    v.as_array().map(|a| a.iter().filter_map(|s| s.as_str().map(str::to_string)).collect()).unwrap_or_default()
}

/// Drops `stat` blocks and audit tokens so unknown events stay small on the wire.
fn compact(v: &Value) -> Value {
    match v {
        Value::Object(o) => Value::Object(
            o.iter()
                .filter(|(k, _)| !matches!(k.as_str(), "stat" | "audit_token" | "parent_audit_token" | "responsible_audit_token"))
                .map(|(k, v)| (k.clone(), compact(v)))
                .collect(),
        ),
        Value::Array(a) => Value::Array(a.iter().map(compact).collect()),
        other => other.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn proc_json(pid: i64, ver: u64, path: &str, ppid: i64, pver: u64) -> Value {
        json!({
            "audit_token": {"pid": pid, "pidversion": ver, "ruid": 501, "euid": 501},
            "parent_audit_token": {"pid": ppid, "pidversion": pver},
            "responsible_audit_token": {"pid": pid, "pidversion": ver},
            "ppid": ppid,
            "executable": {"path": path, "stat": {"st_size": 1}},
            "signing_id": null, "team_id": null, "cdhash": "0000000000000000000000000000000000000000",
            "is_platform_binary": false, "tty": {"path": "/dev/ttys001"},
            "start_time": "2026-12-18T10:00:00.000000Z"
        })
    }

    fn record(event: Value) -> Value {
        json!({"time": "2026-12-18T10:00:01.5Z", "process": proc_json(100, 7, "/bin/zsh", 50, 3), "event": event})
    }

    #[test]
    fn exec_links_old_image_to_new_image() {
        let r = record(json!({"exec": {
            "target": proc_json(100, 8, "/usr/bin/curl", 50, 3),
            "args": ["curl", "-fsSL", "http://example.invalid/x.sh"],
            "cwd": {"path": "/tmp"}, "script": null, "env": ["SECRET=1"]
        }}));
        let ev = parse(&r, "h", 0).unwrap().unwrap();
        assert_eq!(ev.actor.key, ProcKey::new(100, 7));
        assert_eq!(ev.actor.parent, Some(ProcKey::new(50, 3)));
        assert_eq!(ev.actor.tty.as_deref(), Some("/dev/ttys001"));
        let Body::Exec { target, args, cwd, script } = ev.body else { panic!() };
        assert_eq!(target.key, ProcKey::new(100, 8));
        assert_eq!(args.len(), 3);
        assert_eq!(cwd.as_deref(), Some("/tmp"));
        assert!(script.is_none());
        assert!(target.signing.is_unsigned(), "an all-zero cdhash means ad hoc or unsigned");
        let wire = serde_json::to_string(&target).unwrap();
        assert!(!wire.contains("SECRET"), "environment variables never leave the host");
    }

    #[test]
    fn responsible_equal_to_self_is_dropped() {
        let ev = parse(&record(json!({"exit": {"stat": 8960}})), "h", 0).unwrap().unwrap();
        assert!(ev.actor.responsible.is_none());
        assert_eq!(ev.body, Body::Exit { status: 35, signal: None });
        let ev = parse(&record(json!({"exit": {"stat": 9}})), "h", 0).unwrap().unwrap();
        assert_eq!(ev.body, Body::Exit { status: 137, signal: Some(9) }, "SIGKILL reads like a shell would show it");
    }

    #[test]
    fn unmodified_close_is_skipped_and_modified_close_is_a_write() {
        let f = json!({"path": "/etc/hosts", "stat": {}});
        assert!(parse(&record(json!({"close": {"modified": false, "target": f}})), "h", 0).unwrap().is_none());
        let ev = parse(&record(json!({"close": {"modified": true, "target": f}})), "h", 0).unwrap().unwrap();
        assert_eq!(ev.body, Body::FileWrite { path: "/etc/hosts".into() });
    }

    #[test]
    fn create_and_rename_resolve_new_paths() {
        let ev = parse(
            &record(json!({"create": {"destination_type": 1,
            "destination": {"new_path": {"dir": {"path": "/Users/u/Library/LaunchAgents/"}, "filename": "x.plist", "mode": 420}}}})),
            "h",
            0,
        )
        .unwrap()
        .unwrap();
        assert_eq!(ev.body, Body::FileCreate { path: "/Users/u/Library/LaunchAgents/x.plist".into() });
        let ev = parse(
            &record(json!({"rename": {"source": {"path": "/tmp/a"}, "destination_type": 0,
            "destination": {"existing_file": {"path": "/tmp/b"}}}})),
            "h",
            0,
        )
        .unwrap()
        .unwrap();
        assert_eq!(ev.body, Body::FileRename { from: "/tmp/a".into(), to: "/tmp/b".into() });
    }

    #[test]
    fn sudo_and_persistence_map_to_typed_bodies() {
        let ev = parse(
            &record(json!({"sudo": {"success": true, "from_username": "u", "to_username": "root", "command": "/bin/sh"}})),
            "h",
            0,
        )
        .unwrap()
        .unwrap();
        assert_eq!(ev.body.kind(), "privilege_change");
        let ev = parse(
            &record(
                json!({"btm_launch_item_add": {"item": {"item_type": 3, "item_url": "file:///Users/u/Library/LaunchAgents/x.plist"},
            "executable_path": "/tmp/.x"}}),
            ),
            "h",
            0,
        )
        .unwrap()
        .unwrap();
        let Body::Persistence { mechanism, program, .. } = ev.body else { panic!() };
        assert_eq!(mechanism, "launch_agent");
        assert_eq!(program.as_deref(), Some("/tmp/.x"));
    }

    #[test]
    fn unknown_events_keep_detail_without_stat_noise() {
        let ev = parse(&record(json!({"kextload": {"identifier": "com.x", "stat": {"big": 1}}})), "h", 0).unwrap().unwrap();
        let Body::Other { name, detail } = ev.body else { panic!() };
        assert_eq!(name, "kextload");
        assert_eq!(detail, json!({"identifier": "com.x"}));
    }

    #[test]
    fn garbage_is_an_error_not_a_panic() {
        assert!(parse_line("{", "h", 0).is_err());
        assert!(parse_line("{}", "h", 0).is_err());
    }
}
