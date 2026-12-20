//! Replays the event shapes that sim/linux.sh produces through the real rule set, so a rule that
//! cannot match Linux telemetry fails here before it fails on a live host.

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use nightjar_detect::Engine;
use nightjar_proto::{Body, Direction, Event, ProcKey, Process, Signing};

struct Sim {
    engine: Engine,
    id: i64,
    t: i64,
    alerts: Vec<String>,
}

fn p(pid: i32, ppid: i32, path: &str) -> Process {
    Process {
        key: ProcKey::new(pid, pid as u64 * 1000),
        pid,
        ppid,
        parent: (ppid > 0).then(|| ProcKey::new(ppid, ppid as u64 * 1000)),
        responsible: None,
        path: path.into(),
        uid: 0,
        euid: 0,
        start_time: None,
        tty: None,
        signing: Signing::default(),
    }
}

impl Sim {
    fn new() -> Self {
        let engine = Engine::load_dir(std::path::Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../../rules"))).unwrap();
        Self { engine, id: 0, t: 1_700_000_000, alerts: vec![] }
    }

    fn emit(&mut self, actor: Process, body: Body) {
        self.id += 1;
        self.t += 1;
        let ev =
            Event { host: "vm".into(), seq: self.id as u64, time: DateTime::<Utc>::from_timestamp(self.t, 0).unwrap(), actor, body };
        for a in self.engine.evaluate(&ev, self.id, &()) {
            self.alerts.push(a.rule);
        }
    }

    /// fork from `parent` then exec, the way a shell runs a command.
    fn run(&mut self, parent: &Process, pid: i32, path: &str, args: &[&str]) -> Process {
        let child = p(pid, parent.pid, &parent.path);
        self.emit(parent.clone(), Body::Fork { child: child.clone() });
        let target = p(pid, parent.pid, path);
        self.emit(
            child,
            Body::Exec {
                target: target.clone(),
                args: args.iter().map(|s| s.to_string()).collect(),
                cwd: Some("/var/lib/nj-sim".into()),
                script: None,
            },
        );
        target
    }

    fn file(&mut self, actor: &Process, kinds: &[&str], path: &str) {
        for k in kinds {
            let path = path.to_string();
            let body = match *k {
                "create" => Body::FileCreate { path },
                "write" => Body::FileWrite { path },
                _ => Body::FileDelete { path },
            };
            self.emit(actor.clone(), body);
        }
    }

    fn take(&mut self) -> Vec<String> {
        std::mem::take(&mut self.alerts)
    }
}

#[test]
fn every_sim_step_raises_exactly_its_rule() {
    let mut s = Sim::new();
    let init = p(1, 0, "/usr/lib/systemd/systemd");
    let sim = s.run(&init, 100, "/usr/bin/bash", &["bash", "sim/linux.sh"]);
    assert_eq!(s.take(), Vec::<String>::new());
    let mut got: BTreeMap<&str, Vec<String>> = BTreeMap::new();

    s.file(&sim, &["create", "write"], "/var/lib/nj-sim/install.sh");
    let bc = s.run(&sim, 200, "/usr/bin/bash", &["bash", "-c", "curl -s file:///var/lib/nj-sim/install.sh | sh"]);
    s.run(&bc, 201, "/usr/bin/curl", &["curl", "-s", "file:///var/lib/nj-sim/install.sh"]);
    s.run(&bc, 202, "/usr/bin/sh", &["sh"]);
    got.insert("curl-or-wget-piped-to-shell", s.take());

    s.file(&sim, &["create", "write"], "/var/lib/nj-sim/prompt.sh");
    let curl = s.run(&sim, 205, "/usr/bin/curl", &["curl", "-s", "file:///var/lib/nj-sim/prompt.sh"]);
    s.run(&sim, 206, "/usr/bin/sh", &["sh"]);
    s.emit(curl, Body::Exit { status: 0, signal: None });
    got.insert("shell-fed-by-download", s.take());

    let b = s.run(&sim, 210, "/usr/bin/bash", &["bash"]);
    s.emit(
        b,
        Body::Network {
            protocol: "tcp".into(),
            local: "127.0.0.1:0".into(),
            remote: "127.0.0.1:9".into(),
            direction: Direction::Outbound,
        },
    );
    got.insert("shell-outbound-tcp-connection", s.take());

    s.file(&sim, &["create", "write", "delete"], "/etc/cron.d/nj-sim");
    got.insert("cron-file-written", s.take());

    s.file(&sim, &["create", "write", "delete"], "/etc/systemd/system/nj-sim.service");
    got.insert("systemd-unit-written", s.take());

    s.file(&sim, &["create", "write", "delete"], "/etc/ld.so.preload");
    got.insert("ld-so-preload-modified", s.take());

    let modprobe = s.run(&sim, 220, "/usr/sbin/modprobe", &["modprobe", "dummy"]);
    s.emit(modprobe, Body::Persistence { mechanism: "kernel_module".into(), item: "dummy".into(), program: None });
    got.insert("kernel-module-loaded", s.take());

    let py = s.run(&sim, 230, "/usr/bin/python3", &["python3", "-"]);
    let sleep = s.run(&py, 231, "/usr/bin/sleep", &["sleep", "5"]);
    s.emit(py.clone(), Body::ProcessAccess { target: sleep.clone(), access: "ptrace_attach".into() });
    s.emit(py, Body::Signal { target: sleep, signal: 9 });
    got.insert("ptrace-attach-to-other-process", s.take());

    s.run(&sim, 240, "/usr/bin/cp", &["cp", "/usr/bin/true", "/dev/shm/nj-sim-payload"]);
    s.run(&sim, 241, "/dev/shm/nj-sim-payload", &["/dev/shm/nj-sim-payload"]);
    got.insert("exec-from-shared-memory-or-memfd", s.take());

    s.file(&sim, &["create", "write", "delete"], "/home/nj-sim/.bash_history");
    got.insert("shell-history-file-deleted", s.take());

    s.run(&sim, 250, "/usr/bin/chmod", &["chmod", "u+s", "/var/lib/nj-sim/suid-true"]);
    got.insert("setuid-bit-set", s.take());

    s.file(&sim, &["create", "write"], "/home/nj-sim/.ssh/authorized_keys");
    got.insert("ssh-authorized-keys-changed-linux", s.take());

    let ns = s.run(&sim, 260, "/usr/bin/nsenter", &["nsenter", "--target", "1", "--mount", "--uts", "--", "true"]);
    s.run(&ns, 261, "/usr/bin/true", &["true"]);
    got.insert("container-escape-attempt", s.take());

    let decoy = s.run(&sim, 270, "/var/lib/nj-sim/nightjar-agent-linux", &["/var/lib/nj-sim/nightjar-agent-linux", "30"]);
    s.emit(sim.clone(), Body::Signal { target: decoy, signal: 15 });
    got.insert("edr-agent-tampering-linux", s.take());

    s.file(&sim, &["create", "write", "delete"], "/etc/sudoers.d/nj-sim");
    got.insert("sudoers-modified", s.take());

    let sh = s.run(&sim, 280, "/usr/bin/sh", &["sh", "-c", "echo ZWNobyBuaWdodGphcgo= | base64 -d | sh"]);
    s.run(&sh, 281, "/usr/bin/base64", &["base64", "-d"]);
    s.run(&sh, 282, "/usr/bin/sh", &["sh"]);
    got.insert("decoded-payload-to-interpreter", s.take());

    s.run(&sim, 290, "/usr/bin/bash", &["bash", "-c", "true || bash -i >& /dev/tcp/127.0.0.1/9 0>&1"]);
    got.insert("reverse-shell-command-line", s.take());

    let bad: Vec<_> = got.iter().filter(|(rule, alerts)| alerts.as_slice() != [rule.to_string()]).collect();
    assert!(bad.is_empty(), "steps without exactly their own alert: {bad:#?}");
}

#[test]
fn every_linux_rule_is_exercised_by_the_sim() {
    let sim = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../sim/linux.sh")).unwrap();
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../../rules/linux");
    for f in std::fs::read_dir(dir).unwrap() {
        let text = std::fs::read_to_string(f.unwrap().path()).unwrap();
        let id = text.lines().find_map(|l| l.strip_prefix("id: ")).unwrap().trim();
        assert!(sim.contains(&format!("step {id} ")), "sim/linux.sh has no step for {id}");
    }
}
