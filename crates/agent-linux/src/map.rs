//! Turns raw ring buffer records into the shared event schema, keeping a small process table so
//! every event can name its actor's executable, arguments and parent.

use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr};

use chrono::{DateTime, Utc};
use nightjar_proto::{Body, Direction, Event, ProcKey, Process, Signing};

use crate::wire::*;

/// Where facts about processes that started before the agent come from.
pub trait ProcSource {
    fn exe(&self, pid: u32) -> Option<String>;
    fn cmdline(&self, pid: u32) -> Option<Vec<String>>;
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub struct LiveProc;

impl ProcSource for LiveProc {
    fn exe(&self, pid: u32) -> Option<String> {
        std::fs::read_link(format!("/proc/{pid}/exe")).ok().map(|p| p.to_string_lossy().trim_end_matches(" (deleted)").to_string())
    }

    fn cmdline(&self, pid: u32) -> Option<Vec<String>> {
        let raw = std::fs::read(format!("/proc/{pid}/cmdline")).ok()?;
        let v: Vec<String> =
            raw.split(|&b| b == 0).filter(|s| !s.is_empty()).map(|s| String::from_utf8_lossy(s).into_owned()).collect();
        (!v.is_empty()).then_some(v)
    }
}

#[derive(Clone)]
struct Known {
    start: u64,
    path: String,
}

const TABLE_CAP: usize = 65_536;

/// Smaller shifts are ordinary clock slewing. Following each one would give a process a slightly
/// different start time in every event.
const CLOCK_STEP_NS: i128 = 100_000_000;

pub struct Mapper<S: ProcSource> {
    host: String,
    /// Wall-clock time of boot in ns, so boot-relative kernel times become UTC.
    boot_epoch_ns: i128,
    procs: HashMap<u32, Known>,
    src: S,
}

pub fn key(pid: u32, start: u64) -> ProcKey {
    ProcKey::new(pid as i32, start)
}

pub fn cstr(b: &[u8]) -> String {
    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    String::from_utf8_lossy(&b[..end]).into_owned()
}

fn split_args(raw: &[u8], argc: usize) -> Vec<String> {
    let raw = raw.strip_suffix(&[0]).unwrap_or(raw);
    raw.split(|&b| b == 0).take(argc).map(|a| String::from_utf8_lossy(a).into_owned()).collect()
}

pub fn join_path(p: &KPath) -> String {
    let n = (p.depth as usize).min(PATH_PARTS);
    let mut out = String::new();
    // An empty slot is where the kernel walk crossed a mount point.
    for part in p.parts[..n].iter().rev().map(|b| cstr(b)).filter(|s| !s.is_empty()) {
        out.push('/');
        out.push_str(&part);
    }
    if out.is_empty() {
        out.push('/');
    }
    if p.truncated != 0 {
        out.insert_str(0, "<truncated>");
    }
    out
}

/// Kernel wait status, same encoding as on macOS: exit code in bits 8-15, signal in bits 0-6.
pub fn wait_status(w: i32) -> (i32, Option<i32>) {
    let sig = w & 0x7f;
    if sig == 0 { ((w >> 8) & 0xff, None) } else { (128 + sig, Some(sig)) }
}

fn sockaddr(family: u16, addr: &[u8; 16], port: u16) -> String {
    if family == 10 {
        let a = Ipv6Addr::from(*addr);
        match a.to_ipv4_mapped() {
            Some(v4) => format!("{v4}:{port}"),
            None => format!("[{a}]:{port}"),
        }
    } else {
        format!("{}:{port}", Ipv4Addr::new(addr[0], addr[1], addr[2], addr[3]))
    }
}

/// Lexically resolves `rel` against `cwd`, the way the kernel would for a relative exec path.
pub fn resolve(cwd: &str, rel: &str) -> String {
    let mut parts: Vec<&str> = if rel.starts_with('/') { vec![] } else { cwd.split('/').filter(|s| !s.is_empty()).collect() };
    for seg in rel.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            s => parts.push(s),
        }
    }
    format!("/{}", parts.join("/"))
}

/// Pseudo filesystems produce a stream of writes nobody hunts in; cgroup release_agent is the
/// exception because writing it is a container escape.
pub fn noise(path: &str) -> bool {
    if path.ends_with("/release_agent") || path.ends_with("/notify_on_release") {
        return false;
    }
    ["/proc/", "/sys/", "/dev/pts/", "/dev/tty", "/dev/null"].iter().any(|p| path.starts_with(p))
}

fn read<T>(raw: &[u8]) -> Option<T> {
    if raw.len() < std::mem::size_of::<T>() {
        return None;
    }
    // SAFETY: length checked above, and every record type is plain old data.
    Some(unsafe { std::ptr::read_unaligned(raw.as_ptr() as *const T) })
}

impl<S: ProcSource> Mapper<S> {
    pub fn new(host: String, boot_epoch_ns: i128, src: S) -> Self {
        Self { host, boot_epoch_ns, procs: HashMap::new(), src }
    }

    /// Takes a new measurement of the wall-clock time of boot, which moves when the system clock is
    /// corrected. Returns the shift in ns when it was large enough to apply.
    pub fn set_boot_epoch(&mut self, ns: i128) -> Option<i128> {
        let shift = ns - self.boot_epoch_ns;
        (shift.abs() >= CLOCK_STEP_NS).then(|| {
            self.boot_epoch_ns = ns;
            shift
        })
    }

    fn time(&self, boot_ns: u64) -> DateTime<Utc> {
        let ns = self.boot_epoch_ns + boot_ns as i128;
        DateTime::from_timestamp((ns.div_euclid(1_000_000_000)) as i64, (ns.rem_euclid(1_000_000_000)) as u32).unwrap_or_default()
    }

    fn known(&mut self, t: &Task) -> Known {
        if let Some(k) = self.procs.get(&t.pid).filter(|k| k.start == t.start) {
            return k.clone();
        }
        let path = self.src.exe(t.pid).unwrap_or_else(|| format!("[{}]", cstr(&t.comm)));
        let k = Known { start: t.start, path };
        self.remember(t.pid, k.clone());
        k
    }

    fn remember(&mut self, pid: u32, k: Known) {
        if self.procs.len() >= TABLE_CAP && !self.procs.contains_key(&pid) {
            self.procs.clear();
        }
        self.procs.insert(pid, k);
    }

    fn process(&self, t: &Task, path: String) -> Process {
        Process {
            key: key(t.pid, t.start),
            pid: t.pid as i32,
            ppid: t.ppid as i32,
            parent: (t.ppid > 0).then(|| key(t.ppid, t.pstart)),
            responsible: None,
            path,
            uid: t.uid,
            euid: t.euid,
            start_time: Some(self.time(t.start)),
            tty: None,
            signing: Signing::default(),
        }
    }

    fn actor(&mut self, t: &Task) -> Process {
        let k = self.known(t);
        self.process(t, k.path)
    }

    /// Maps one ring buffer record.
    pub fn map(&mut self, raw: &[u8], seq: u64) -> Option<Event> {
        let hdr: Header = read(raw)?;
        let body = match hdr.kind {
            K_EXEC => return self.exec(raw, seq),
            K_FORK => {
                let f: ForkEv = read(raw)?;
                let parent = self.known(&f.hdr.task);
                self.remember(f.child.pid, Known { start: f.child.start, ..parent.clone() });
                Body::Fork { child: self.process(&f.child, parent.path) }
            }
            K_EXIT => {
                let e: ExitEv = read(raw)?;
                let actor = self.actor(&e.hdr.task);
                self.procs.remove(&e.hdr.task.pid);
                let (status, signal) = wait_status(e.code as i32);
                return Some(Event {
                    host: self.host.clone(),
                    seq,
                    time: self.time(hdr.time),
                    actor,
                    body: Body::Exit { status, signal },
                });
            }
            K_CREATE | K_WRITE | K_UNLINK => {
                let f: Box<FileEv> = Box::new(read(raw)?);
                let path = join_path(&f.path);
                if noise(&path) {
                    return None;
                }
                match hdr.kind {
                    K_CREATE => Body::FileCreate { path },
                    K_WRITE => Body::FileWrite { path },
                    _ => Body::FileDelete { path },
                }
            }
            K_RENAME => {
                let r: Box<RenameEv> = Box::new(read(raw)?);
                let (from, to) = (join_path(&r.from), join_path(&r.to));
                if noise(&to) {
                    return None;
                }
                Body::FileRename { from, to }
            }
            K_SIGNAL => {
                let s: SignalEv = read(raw)?;
                let path = self.known(&s.target).path;
                Body::Signal { target: self.process(&s.target, path), signal: s.sig }
            }
            K_ACCESS => {
                let a: AccessEv = read(raw)?;
                let path = self.known(&a.target).path;
                // PTRACE_MODE_REALCREDS marks ptrace(2) and process_vm_*; FSCREDS marks /proc/PID/mem.
                let access = if a.mode & 0x10 != 0 { "ptrace_attach" } else { "proc_mem" };
                Body::ProcessAccess { target: self.process(&a.target, path), access: access.into() }
            }
            K_MODULE => {
                let m: ModuleEv = read(raw)?;
                Body::Persistence { mechanism: "kernel_module".into(), item: cstr(&m.name), program: None }
            }
            K_NET => {
                let n: NetEv = read(raw)?;
                let local = sockaddr(n.family, &n.saddr, n.sport);
                let (remote, direction) = if n.dir == NET_LISTEN {
                    ("*".to_string(), Direction::Listen)
                } else {
                    (sockaddr(n.family, &n.daddr, n.dport), Direction::Outbound)
                };
                Body::Network { protocol: "tcp".into(), local, remote, direction }
            }
            _ => return None,
        };
        let actor = self.actor(&hdr.task);
        Some(Event { host: self.host.clone(), seq, time: self.time(hdr.time), actor, body })
    }

    fn exec(&mut self, raw: &[u8], seq: u64) -> Option<Event> {
        let e: Box<ExecEv> = Box::new(read(raw)?);
        let t = e.hdr.task;
        let filename = cstr(&e.filename);
        let interp = cstr(&e.interp);
        let exe = join_path(&e.exe);
        let cwd = Some(join_path(&e.cwd));

        let invoked = |name: &str| -> String {
            if name.starts_with('/') {
                resolve("/", name)
            } else {
                match &cwd {
                    Some(c) if !name.is_empty() => resolve(c, name),
                    _ => exe.clone(),
                }
            }
        };
        // The name the program was invoked by keeps symlinked names like python3 and sh intact;
        // a script's own path is reported as the script and its interpreter as the image.
        let (path, script) = if !interp.is_empty() && interp != filename {
            (invoked(&interp), Some(invoked(&filename)))
        } else {
            (invoked(&filename), None)
        };

        let old = self.procs.get(&t.pid).filter(|k| k.start == t.start).cloned();
        let actor_path = old.as_ref().map(|k| k.path.clone()).unwrap_or_else(|| path.clone());
        let actor = self.process(&t, actor_path);

        let raw_args = &e.args[..(e.args_len as usize).min(e.args.len())];
        let args = match split_args(raw_args, e.argc as usize) {
            a if a.iter().all(String::is_empty) => self.src.cmdline(t.pid).unwrap_or_else(|| vec![filename.clone()]),
            mut a => {
                // The kernel puts the interpreter and its option in front of a script's path.
                if script.is_some()
                    && let Some(i) = a.iter().skip(1).position(|s| *s == filename)
                {
                    a.drain(..=i);
                }
                a
            }
        };
        let target = self.process(&t, path.clone());
        self.remember(t.pid, Known { start: t.start, path });
        Some(Event {
            host: self.host.clone(),
            seq,
            time: self.time(e.hdr.time),
            actor,
            body: Body::Exec { target, args, cwd, script },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct NoProc;
    impl ProcSource for NoProc {
        fn exe(&self, _: u32) -> Option<String> {
            None
        }
        fn cmdline(&self, _: u32) -> Option<Vec<String>> {
            None
        }
    }

    struct FakeProc;
    impl ProcSource for FakeProc {
        fn exe(&self, pid: u32) -> Option<String> {
            (pid == 50).then(|| "/usr/bin/bash".into())
        }
        fn cmdline(&self, pid: u32) -> Option<Vec<String>> {
            (pid == 50).then(|| vec!["-bash".into()])
        }
    }

    fn bytes<T>(v: &T) -> Vec<u8> {
        // SAFETY: test records are plain old data.
        unsafe { std::slice::from_raw_parts(v as *const T as *const u8, std::mem::size_of::<T>()).to_vec() }
    }

    fn zeroed<T>() -> Box<T> {
        // SAFETY: every record type is valid when all zero.
        unsafe { Box::new(std::mem::zeroed()) }
    }

    fn fill(buf: &mut [u8], s: &str) {
        buf[..s.len()].copy_from_slice(s.as_bytes());
    }

    fn task(pid: u32, start: u64, ppid: u32, pstart: u64, comm: &str) -> Task {
        let mut t = Task { pid, ppid, start, pstart, uid: 1000, euid: 0, comm: [0; 16] };
        fill(&mut t.comm, comm);
        t
    }

    fn hdr(kind: u32, t: Task) -> Header {
        Header { kind, tid: t.pid, time: 5_000_000_000, task: t }
    }

    fn kpath(p: &str) -> KPath {
        let mut k = KPath { depth: 0, truncated: 0, parts: [[0; NAME_LEN]; PATH_PARTS] };
        for (i, part) in p.split('/').filter(|s| !s.is_empty()).rev().enumerate() {
            fill(&mut k.parts[i], part);
            k.depth += 1;
        }
        k
    }

    fn mapper<S: ProcSource>(s: S) -> Mapper<S> {
        Mapper::new("vm".into(), 1_700_000_000_000_000_000, s)
    }

    fn exec_ev(t: Task, filename: &str, interp: &str, exe: &str, cwd: &str) -> Box<ExecEv> {
        let mut e: Box<ExecEv> = zeroed();
        e.hdr = hdr(K_EXEC, t);
        fill(&mut e.filename, filename);
        fill(&mut e.interp, interp);
        e.exe = kpath(exe);
        e.cwd = kpath(cwd);
        e
    }

    fn with_args(mut e: Box<ExecEv>, args: &[&str]) -> Box<ExecEv> {
        let raw: Vec<u8> = args.iter().flat_map(|a| a.bytes().chain([0])).collect();
        let n = raw.len().min(e.args.len());
        e.args[..n].copy_from_slice(&raw[..n]);
        e.args_len = n as u32;
        e.argc = args.len() as u32;
        e
    }

    #[test]
    fn records_are_the_sizes_the_bpf_side_reserves() {
        assert_eq!(std::mem::size_of::<Task>(), 48);
        assert_eq!(std::mem::size_of::<Header>(), 64);
        assert_eq!(std::mem::size_of::<KPath>(), 8 + NAME_LEN * PATH_PARTS);
        assert_eq!(std::mem::size_of::<ExecEv>() % 8, 0);
    }

    #[test]
    fn key_is_pid_and_boot_relative_start() {
        assert_eq!(key(4242, 987_654_321).0, "4242.987654321");
    }

    #[test]
    fn exec_carries_arguments_and_keeps_invoked_name() {
        let mut m = mapper(NoProc);
        let sh = task(100, 77, 50, 11, "sh");
        let exec = exec_ev(sh, "/usr/bin/sh", "/usr/bin/sh", "/usr/bin/dash", "/var/lib/x");
        let ev = m.map(&bytes(&*with_args(exec, &["sh", "-c", "", "echo hi", ""])), 1).unwrap();
        assert_eq!(ev.seq, 1);
        assert_eq!(ev.time.timestamp(), 1_700_000_005);
        let Body::Exec { target, args, cwd, script } = ev.body else { panic!() };
        assert_eq!(target.path, "/usr/bin/sh", "symlinked name wins over the resolved dash");
        assert_eq!(target.key, ProcKey::new(100, 77));
        assert_eq!(target.parent, Some(ProcKey::new(50, 11)));
        assert_eq!((target.uid, target.euid), (1000, 0));
        assert_eq!(args, vec!["sh", "-c", "", "echo hi", ""], "empty arguments keep their place");
        assert_eq!(cwd.as_deref(), Some("/var/lib/x"));
        assert!(script.is_none());
        assert!(target.signing.is_unsigned() && target.responsible.is_none());
    }

    #[test]
    fn relative_exec_and_scripts_resolve_against_cwd() {
        let mut m = mapper(NoProc);
        let t = task(7, 1, 1, 1, "payload");
        let ev = m.map(&bytes(&*exec_ev(t, "./.cache/payload", "./.cache/payload", "/tmp/w/.cache/payload", "/tmp/w")), 0).unwrap();
        let Body::Exec { target, .. } = ev.body else { panic!() };
        assert_eq!(target.path, "/tmp/w/.cache/payload");

        let ev = m.map(&bytes(&*exec_ev(t, "./stage.sh", "/bin/sh", "/usr/bin/dash", "/tmp/w")), 1).unwrap();
        let Body::Exec { target, script, args, .. } = ev.body else { panic!() };
        assert_eq!(target.path, "/bin/sh");
        assert_eq!(script.as_deref(), Some("/tmp/w/stage.sh"));
        assert_eq!(args, vec!["./stage.sh"], "without arguments the filename stands in");
        assert_eq!(ev.actor.path, "/tmp/w/.cache/payload", "the actor is the image before exec");
    }

    #[test]
    fn script_arguments_start_at_the_script() {
        let mut m = mapper(NoProc);
        let t = task(7, 1, 1, 1, "stage.sh");
        let mut args = |argv: &[&str]| {
            let exec = exec_ev(t, "./stage.sh", "/bin/sh", "/usr/bin/dash", "/tmp/w");
            let Body::Exec { args, .. } = m.map(&bytes(&*with_args(exec, argv)), 0).unwrap().body else { panic!() };
            args
        };
        assert_eq!(args(&["/bin/sh", "./stage.sh", "a"]), vec!["./stage.sh", "a"]);
        assert_eq!(args(&["/bin/sh", "-e", "./stage.sh", "./stage.sh"]), vec!["./stage.sh", "./stage.sh"]);
    }

    #[test]
    fn arguments_past_the_buffer_are_cut() {
        let mut m = mapper(NoProc);
        let long = "x".repeat(ARG_CHUNK * ARG_CHUNKS);
        let exec = exec_ev(task(7, 1, 1, 1, "true"), "/bin/true", "/bin/true", "/bin/true", "/");
        let ev = m.map(&bytes(&*with_args(exec, &["true", &long, "lost"])), 0).unwrap();
        let Body::Exec { args, .. } = ev.body else { panic!() };
        assert_eq!(args.len(), 2);
        assert_eq!(args[1].len(), ARG_CHUNK * ARG_CHUNKS - "true ".len());
    }

    #[test]
    fn fork_child_inherits_image_and_links_to_parent() {
        let mut m = mapper(FakeProc);
        let bash = task(50, 11, 1, 1, "bash");
        let mut f: Box<ForkEv> = zeroed();
        f.hdr = hdr(K_FORK, bash);
        f.child = task(51, 99, 50, 11, "bash");
        let ev = m.map(&bytes(&*f), 0).unwrap();
        assert_eq!(ev.actor.path, "/usr/bin/bash", "pre-existing process is filled in from /proc");
        let Body::Fork { child } = ev.body else { panic!() };
        assert_eq!(child.key, ProcKey::new(51, 99));
        assert_eq!(child.parent, Some(ProcKey::new(50, 11)));
        assert_eq!(child.path, "/usr/bin/bash");
    }

    #[test]
    fn pid_reuse_does_not_inherit_the_old_image() {
        let mut m = mapper(NoProc);
        m.map(&bytes(&*exec_ev(task(9, 1, 1, 1, "a"), "/usr/bin/a", "/usr/bin/a", "/usr/bin/a", "/")), 0).unwrap();
        let mut w: Box<FileEv> = zeroed();
        w.hdr = hdr(K_WRITE, task(9, 2, 1, 1, "b"));
        w.path = kpath("/etc/cron.d/x");
        let ev = m.map(&bytes(&*w), 1).unwrap();
        assert_eq!(ev.actor.path, "[b]");
        assert_eq!(ev.actor.key, ProcKey::new(9, 2));
        assert_eq!(ev.body, Body::FileWrite { path: "/etc/cron.d/x".into() });
    }

    #[test]
    fn exit_status_and_signal_decode_like_wait() {
        let mut m = mapper(NoProc);
        let mut e: Box<ExitEv> = zeroed();
        e.hdr = hdr(K_EXIT, task(3, 1, 1, 1, "x"));
        e.code = 35 << 8;
        assert_eq!(m.map(&bytes(&*e), 0).unwrap().body, Body::Exit { status: 35, signal: None });
        e.code = 9;
        assert_eq!(m.map(&bytes(&*e), 0).unwrap().body, Body::Exit { status: 137, signal: Some(9) });
    }

    #[test]
    fn file_records_map_and_pseudo_files_are_dropped() {
        let mut m = mapper(NoProc);
        let t = task(3, 1, 1, 1, "x");
        let mut f: Box<FileEv> = zeroed();
        f.hdr = hdr(K_CREATE, t);
        f.path = kpath("/etc/systemd/system/x.service");
        assert_eq!(m.map(&bytes(&*f), 0).unwrap().body, Body::FileCreate { path: "/etc/systemd/system/x.service".into() });
        f.hdr.kind = K_UNLINK;
        assert_eq!(m.map(&bytes(&*f), 0).unwrap().body, Body::FileDelete { path: "/etc/systemd/system/x.service".into() });
        f.hdr.kind = K_WRITE;
        f.path = kpath("/proc/self/attr/current");
        assert!(m.map(&bytes(&*f), 0).is_none());
        f.path = kpath("/sys/fs/cgroup/x/release_agent");
        assert!(m.map(&bytes(&*f), 0).is_some(), "release_agent writes are kept");

        let mut r: Box<RenameEv> = zeroed();
        r.hdr = hdr(K_RENAME, t);
        r.from = kpath("/root/.bash_history");
        r.to = kpath("/tmp/h");
        assert_eq!(m.map(&bytes(&*r), 0).unwrap().body, Body::FileRename { from: "/root/.bash_history".into(), to: "/tmp/h".into() });
    }

    #[test]
    fn path_join_handles_root_and_truncation() {
        assert_eq!(join_path(&kpath("/")), "/");
        let mut k = kpath("/a/b");
        k.truncated = 1;
        assert_eq!(join_path(&k), "<truncated>/a/b");
        let mut m = kpath("/home/me/f");
        m.parts.copy_within(1..3, 2);
        m.parts[1] = [0; NAME_LEN];
        m.depth = 4;
        assert_eq!(join_path(&m), "/home/me/f", "an empty slot marks a mount crossing");
        assert_eq!(resolve("/tmp/w", "../x/./y"), "/tmp/x/y");
        assert_eq!(resolve("/", "/usr//bin/sh"), "/usr/bin/sh");
    }

    #[test]
    fn signal_and_ptrace_name_their_target() {
        let mut m = mapper(NoProc);
        let victim = task(20, 5, 1, 1, "nightjar-agent-");
        m.map(
            &bytes(&*exec_ev(victim, "/opt/nightjar-agent-linux", "/opt/nightjar-agent-linux", "/opt/nightjar-agent-linux", "/")),
            0,
        );
        let mut s: Box<SignalEv> = zeroed();
        s.hdr = hdr(K_SIGNAL, task(30, 6, 1, 1, "bash"));
        s.target = victim;
        s.sig = 15;
        let Body::Signal { target, signal } = m.map(&bytes(&*s), 0).unwrap().body else { panic!() };
        assert_eq!((target.path.as_str(), signal), ("/opt/nightjar-agent-linux", 15));

        let mut a: Box<AccessEv> = zeroed();
        a.hdr = hdr(K_ACCESS, task(30, 6, 1, 1, "python3"));
        a.target = victim;
        a.mode = 0x02 | 0x10;
        let Body::ProcessAccess { target, access } = m.map(&bytes(&*a), 0).unwrap().body else { panic!() };
        assert_eq!((target.key.0.as_str(), access.as_str()), ("20.5", "ptrace_attach"));
        a.mode = 0x02 | 0x08;
        let Body::ProcessAccess { access, .. } = m.map(&bytes(&*a), 0).unwrap().body else { panic!() };
        assert_eq!(access, "proc_mem");
    }

    #[test]
    fn module_and_network_records() {
        let mut m = mapper(NoProc);
        let t = task(40, 1, 1, 1, "modprobe");
        let mut md: Box<ModuleEv> = zeroed();
        md.hdr = hdr(K_MODULE, t);
        fill(&mut md.name, "dummy");
        assert_eq!(
            m.map(&bytes(&*md), 0).unwrap().body,
            Body::Persistence { mechanism: "kernel_module".into(), item: "dummy".into(), program: None }
        );

        let mut n: Box<NetEv> = zeroed();
        n.hdr = hdr(K_NET, task(41, 1, 1, 1, "bash"));
        n.family = 2;
        n.dir = NET_CONNECT;
        n.saddr[..4].copy_from_slice(&[127, 0, 0, 1]);
        n.daddr[..4].copy_from_slice(&[10, 0, 0, 9]);
        n.dport = 4444;
        let Body::Network { protocol, local, remote, direction } = m.map(&bytes(&*n), 0).unwrap().body else { panic!() };
        assert_eq!(
            (protocol.as_str(), local.as_str(), remote.as_str(), direction),
            ("tcp", "127.0.0.1:0", "10.0.0.9:4444", Direction::Outbound)
        );

        n.family = 10;
        n.dir = NET_LISTEN;
        n.saddr = Ipv6Addr::UNSPECIFIED.octets();
        n.sport = 8740;
        let Body::Network { local, remote, direction, .. } = m.map(&bytes(&*n), 0).unwrap().body else { panic!() };
        assert_eq!((local.as_str(), remote.as_str(), direction), ("[::]:8740", "*", Direction::Listen));
    }

    #[test]
    fn short_or_unknown_records_are_ignored() {
        let mut m = mapper(NoProc);
        assert!(m.map(&[1, 2, 3], 0).is_none());
        let h = hdr(99, task(1, 1, 0, 0, "x"));
        assert!(m.map(&bytes(&h), 0).is_none());
    }

    #[test]
    fn event_times_follow_a_clock_change_but_not_small_drift() {
        let boot = 1_700_000_000_000_000_000;
        let mut m = mapper(NoProc);
        let before = m.time(5_000_000_000);
        assert_eq!(m.set_boot_epoch(boot + 20_000_000), None);
        assert_eq!(m.time(5_000_000_000), before);
        let three_hours = 3 * 3600 * 1_000_000_000;
        assert_eq!(m.set_boot_epoch(boot + three_hours), Some(three_hours));
        assert_eq!((m.time(5_000_000_000) - before).num_seconds(), 3 * 3600);
        assert_eq!(m.set_boot_epoch(boot), Some(-three_hours), "and back again");
        assert_eq!(m.time(5_000_000_000), before);
    }
}
