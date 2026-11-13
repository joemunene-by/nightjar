//! TCP and UDP connection telemetry for macOS by polling the kernel's per-process socket table.
//!
//! Endpoint Security has no socket events and the Network Extension entitlement is not ours, so
//! each poll walks every process with libproc, diffs against the previous snapshot and reports
//! sockets that appeared in between. Connections that open and close inside one interval are
//! missed; that is the price of polling.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use chrono::Utc;
use nightjar_proto::{Body, Direction, Event, ProcKey, Process};

pub const DEFAULT_INTERVAL: Duration = Duration::from_secs(2);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Proto {
    Tcp,
    Udp,
}

impl Proto {
    fn name(self) -> &'static str {
        match self {
            Proto::Tcp => "tcp",
            Proto::Udp => "udp",
        }
    }
}

/// One socket as the kernel reports it. `remote` is None for listeners and unconnected UDP.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Sock {
    pub pid: i32,
    pub proto: Proto,
    pub local: SocketAddr,
    pub remote: Option<SocketAddr>,
}

pub struct NetPoller {
    host: String,
    own_pid: i32,
    seen: HashSet<Sock>,
    primed: bool,
    known: HashMap<i32, Process>,
}

impl NetPoller {
    pub fn new(host: &str) -> Self {
        if !sys::is_root() {
            tracing::warn!("network polling without root only sees this user's processes");
        }
        Self { host: host.to_string(), own_pid: std::process::id() as i32, seen: HashSet::new(), primed: false, known: HashMap::new() }
    }

    /// Feed every Endpoint Security event here so connection events reuse the exact `Process`
    /// (signing, parent, responsible, tty) that exec and fork already reported for that image.
    pub fn observe(&mut self, ev: &Event) {
        let a = &ev.actor;
        match self.known.get(&a.pid) {
            Some(p) if p.key == a.key => {}
            _ => {
                self.known.insert(a.pid, a.clone());
            }
        }
        match &ev.body {
            Body::Exec { target, .. } => {
                self.known.insert(target.pid, target.clone());
            }
            Body::Fork { child } => {
                self.known.insert(child.pid, child.clone());
            }
            Body::Exit { .. } => {
                self.known.remove(&a.pid);
            }
            _ => {}
        }
    }

    /// Takes one snapshot and returns an event per socket that was not there last time. The
    /// first call only records a baseline. Events carry `seq` 0; the caller numbers them.
    pub fn poll(&mut self) -> Vec<Event> {
        let (pids, socks) = sys::snapshot(self.own_pid);
        self.known.retain(|pid, _| pids.contains(pid));
        let fresh = diff(&self.seen, &socks);
        self.seen = socks.into_iter().collect();
        if !self.primed {
            self.primed = true;
            return vec![];
        }
        let mut actors: HashMap<i32, Option<Process>> = HashMap::new();
        let mut out = Vec::with_capacity(fresh.len());
        for (s, direction) in fresh {
            let actor = actors.entry(s.pid).or_insert_with(|| self.resolve(s.pid)).clone();
            let Some(actor) = actor else { continue };
            out.push(Event { host: self.host.clone(), seq: 0, time: Utc::now(), actor, body: body(&s, direction) });
        }
        out
    }

    /// Endpoint Security keys images by pid plus pidversion. libproc cannot give the pidversion,
    /// but the task's audit token can, so the key here is the same one eslogger stamps.
    fn resolve(&mut self, pid: i32) -> Option<Process> {
        let live = sys::proc_key(pid);
        if let Some(p) = self.known.get(&pid)
            && live.as_ref().is_none_or(|k| *k == p.key)
        {
            return Some(p.clone());
        }
        let p = sys::describe(pid, live.unwrap_or_else(|| ProcKey::new(pid, 0)))?;
        self.known.insert(pid, p.clone());
        Some(p)
    }
}

fn body(s: &Sock, direction: Direction) -> Body {
    Body::Network {
        protocol: s.proto.name().into(),
        local: s.local.to_string(),
        remote: s.remote.map(|r| r.to_string()).unwrap_or_default(),
        direction,
    }
}

/// A connected socket is inbound when its local port is one some process is listening on.
pub fn diff(seen: &HashSet<Sock>, cur: &[Sock]) -> Vec<(Sock, Direction)> {
    let listening: Vec<&SocketAddr> = cur.iter().filter(|s| s.proto == Proto::Tcp && s.remote.is_none()).map(|s| &s.local).collect();
    let accepted =
        |local: &SocketAddr| listening.iter().any(|l| l.port() == local.port() && (l.ip().is_unspecified() || l.ip() == local.ip()));
    let mut out = Vec::new();
    let mut emitted = HashSet::new();
    for s in cur {
        if seen.contains(s) || !emitted.insert(s) {
            continue;
        }
        let d = match (s.proto, s.remote) {
            (_, None) => Direction::Listen,
            (Proto::Tcp, Some(_)) if accepted(&s.local) => Direction::Inbound,
            _ => Direction::Outbound,
        };
        out.push((s.clone(), d));
    }
    out
}

/// IPv6 sockets carry IPv4 peers as `::ffff:a.b.c.d`; report those as plain IPv4.
pub fn unmap(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        v4 => v4,
    }
}

#[cfg(target_os = "macos")]
mod sys {
    use std::collections::HashSet;
    use std::ffi::{c_int, c_uint, c_void};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

    use chrono::DateTime;
    use nightjar_proto::{ProcKey, Process, Signing};

    use super::{Proto, Sock, unmap};

    const PROC_PIDLISTFDS: c_int = 1;
    const PROC_PIDTBSDINFO: c_int = 3;
    const PROC_PIDFDSOCKETINFO: c_int = 3;
    const PROX_FDTYPE_SOCKET: u32 = 2;
    const SOCKINFO_IN: i32 = 1;
    const SOCKINFO_TCP: i32 = 2;
    const INI_IPV4: u8 = 0x1;
    const TSI_S_LISTEN: i32 = 1;
    const TSI_S_TIME_WAIT: i32 = 10;
    const TASK_AUDIT_TOKEN: c_int = 15;
    const CS_OPS_STATUS: c_uint = 0;
    const CS_OPS_CDHASH: c_uint = 5;
    const CS_OPS_IDENTITY: c_uint = 11;
    const CS_OPS_TEAMID: c_uint = 14;
    const CS_ADHOC: u32 = 0x2;
    const CS_PLATFORM_BINARY: u32 = 0x0400_0000;

    // Offsets into struct socket_fdinfo and proc_bsdinfo, measured with offsetof() against the
    // macOS 26 SDK. The kernel ABI for these has been stable since 10.6.
    const SOCKET_FDINFO_SIZE: usize = 792;
    const SOI_KIND: usize = 24 + 232;
    const SOI_PROTO: usize = 24 + 240;
    const INSI_FPORT: usize = SOI_PROTO;
    const INSI_LPORT: usize = SOI_PROTO + 4;
    const INSI_VFLAG: usize = SOI_PROTO + 24;
    const INSI_FADDR: usize = SOI_PROTO + 32;
    const INSI_LADDR: usize = SOI_PROTO + 48;
    const TCPSI_STATE: usize = SOI_PROTO + 80;
    const BSDINFO_SIZE: usize = 136;

    #[repr(C, align(8))]
    struct Buf<const N: usize>([u8; N]);

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct FdInfo {
        fd: i32,
        kind: u32,
    }

    unsafe extern "C" {
        fn proc_listallpids(buf: *mut c_void, size: c_int) -> c_int;
        fn proc_pidinfo(pid: c_int, flavor: c_int, arg: u64, buf: *mut c_void, size: c_int) -> c_int;
        fn proc_pidfdinfo(pid: c_int, fd: c_int, flavor: c_int, buf: *mut c_void, size: c_int) -> c_int;
        fn proc_pidpath(pid: c_int, buf: *mut c_void, size: u32) -> c_int;
        fn csops(pid: c_int, ops: c_uint, addr: *mut c_void, size: usize) -> c_int;
        fn task_name_for_pid(task: u32, pid: c_int, out: *mut u32) -> c_int;
        fn task_info(task: u32, flavor: c_int, info: *mut u32, count: *mut u32) -> c_int;
        fn mach_port_deallocate(task: u32, name: u32) -> c_int;
        fn geteuid() -> u32;
        static mach_task_self_: u32;
    }

    pub fn is_root() -> bool {
        unsafe { geteuid() == 0 }
    }

    fn u32_at(b: &[u8], o: usize) -> u32 {
        u32::from_ne_bytes(b[o..o + 4].try_into().unwrap())
    }

    fn i32_at(b: &[u8], o: usize) -> i32 {
        i32::from_ne_bytes(b[o..o + 4].try_into().unwrap())
    }

    fn u64_at(b: &[u8], o: usize) -> u64 {
        u64::from_ne_bytes(b[o..o + 8].try_into().unwrap())
    }

    fn pids() -> Vec<i32> {
        let n = unsafe { proc_listallpids(std::ptr::null_mut(), 0) };
        if n <= 0 {
            return vec![];
        }
        let mut v = vec![0i32; n as usize + 64];
        let got = unsafe { proc_listallpids(v.as_mut_ptr().cast(), (v.len() * 4) as c_int) };
        v.truncate(got.max(0) as usize);
        v
    }

    fn fds(pid: i32, buf: &mut Vec<FdInfo>) -> bool {
        let need = unsafe { proc_pidinfo(pid, PROC_PIDLISTFDS, 0, std::ptr::null_mut(), 0) };
        if need <= 0 {
            return false;
        }
        let cap = need as usize / size_of::<FdInfo>() + 16;
        buf.clear();
        buf.resize(cap, FdInfo::default());
        let got = unsafe { proc_pidinfo(pid, PROC_PIDLISTFDS, 0, buf.as_mut_ptr().cast(), (cap * size_of::<FdInfo>()) as c_int) };
        if got <= 0 {
            return false;
        }
        buf.truncate(got as usize / size_of::<FdInfo>());
        true
    }

    fn addr(b: &[u8], at: usize, port_at: usize, v4: bool) -> SocketAddr {
        let port = u16::from_be(u32_at(b, port_at) as u16);
        let ip = if v4 {
            IpAddr::V4(Ipv4Addr::new(b[at + 12], b[at + 13], b[at + 14], b[at + 15]))
        } else {
            let raw: [u8; 16] = b[at..at + 16].try_into().unwrap();
            unmap(IpAddr::V6(Ipv6Addr::from(raw)))
        };
        SocketAddr::new(ip, port)
    }

    fn socket(pid: i32, fd: i32) -> Option<Sock> {
        let mut buf = Buf([0u8; SOCKET_FDINFO_SIZE]);
        let got = unsafe { proc_pidfdinfo(pid, fd, PROC_PIDFDSOCKETINFO, buf.0.as_mut_ptr().cast(), SOCKET_FDINFO_SIZE as c_int) };
        if got as usize != SOCKET_FDINFO_SIZE {
            return None;
        }
        let b = &buf.0;
        let proto = match i32_at(b, SOI_KIND) {
            SOCKINFO_TCP => Proto::Tcp,
            SOCKINFO_IN => Proto::Udp,
            _ => return None,
        };
        let v4 = b[INSI_VFLAG] & INI_IPV4 != 0;
        let local = addr(b, INSI_LADDR, INSI_LPORT, v4);
        let remote = addr(b, INSI_FADDR, INSI_FPORT, v4);
        let connected = remote.port() != 0 && !remote.ip().is_unspecified();
        match proto {
            Proto::Tcp => match i32_at(b, TCPSI_STATE) {
                TSI_S_LISTEN => Some(Sock { pid, proto, local, remote: None }),
                s if s > TSI_S_LISTEN && s < TSI_S_TIME_WAIT && connected => Some(Sock { pid, proto, local, remote: Some(remote) }),
                _ => None,
            },
            Proto::Udp if local.port() == 0 => None,
            Proto::Udp => Some(Sock { pid, proto, local, remote: connected.then_some(remote) }),
        }
    }

    pub fn snapshot(skip: i32) -> (HashSet<i32>, Vec<Sock>) {
        let all = pids();
        let mut out = Vec::new();
        let mut fdbuf = Vec::new();
        for &pid in &all {
            if pid <= 0 || pid == skip || !fds(pid, &mut fdbuf) {
                continue;
            }
            for f in fdbuf.iter().filter(|f| f.kind == PROX_FDTYPE_SOCKET) {
                out.extend(socket(pid, f.fd));
            }
        }
        (all.into_iter().collect(), out)
    }

    pub fn proc_key(pid: i32) -> Option<ProcKey> {
        let mut port = 0u32;
        let me = unsafe { mach_task_self_ };
        if unsafe { task_name_for_pid(me, pid, &mut port) } != 0 {
            return None;
        }
        let mut tok = [0u32; 8];
        let mut count = 8u32;
        let kr = unsafe { task_info(port, TASK_AUDIT_TOKEN, tok.as_mut_ptr(), &mut count) };
        unsafe { mach_port_deallocate(me, port) };
        (kr == 0 && tok[5] as i32 == pid).then(|| ProcKey::new(pid, tok[7] as u64))
    }

    fn path(pid: i32) -> Option<String> {
        let mut buf = [0u8; 4096];
        let n = unsafe { proc_pidpath(pid, buf.as_mut_ptr().cast(), buf.len() as u32) };
        (n > 0).then(|| String::from_utf8_lossy(&buf[..n as usize]).into_owned())
    }

    fn cs_string(pid: i32, op: c_uint) -> Option<String> {
        let mut buf = [0u8; 512];
        if unsafe { csops(pid, op, buf.as_mut_ptr().cast(), buf.len()) } != 0 {
            return None;
        }
        let s = &buf[8..];
        let end = s.iter().position(|&c| c == 0)?;
        (end > 0).then(|| String::from_utf8_lossy(&s[..end]).into_owned())
    }

    fn signing(pid: i32) -> Signing {
        let mut flags = 0u32;
        let ok = unsafe { csops(pid, CS_OPS_STATUS, (&mut flags as *mut u32).cast(), 4) } == 0;
        let mut hash = [0u8; 20];
        let cdhash = (unsafe { csops(pid, CS_OPS_CDHASH, hash.as_mut_ptr().cast(), 20) } == 0 && hash.iter().any(|&b| b != 0))
            .then(|| hash.iter().map(|b| format!("{b:02x}")).collect());
        Signing {
            signing_id: cs_string(pid, CS_OPS_IDENTITY),
            team_id: cs_string(pid, CS_OPS_TEAMID),
            platform_binary: ok && flags & CS_PLATFORM_BINARY != 0,
            cdhash,
            adhoc: ok && flags & CS_ADHOC != 0,
        }
    }

    /// Builds the actor for a process that started before the agent, so no exec was seen.
    pub fn describe(pid: i32, key: ProcKey) -> Option<Process> {
        let path = path(pid)?;
        let mut bsd = Buf([0u8; BSDINFO_SIZE]);
        let got = unsafe { proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, bsd.0.as_mut_ptr().cast(), BSDINFO_SIZE as c_int) };
        let b = (got as usize == BSDINFO_SIZE).then_some(&bsd.0);
        let ppid = b.map(|b| u32_at(b, 16) as i32).unwrap_or(0);
        Some(Process {
            key,
            pid,
            ppid,
            parent: (ppid > 0).then(|| proc_key(ppid)).flatten(),
            responsible: None,
            path,
            uid: b.map(|b| u32_at(b, 28)).unwrap_or(0),
            euid: b.map(|b| u32_at(b, 20)).unwrap_or(0),
            start_time: b.and_then(|b| DateTime::from_timestamp(u64_at(b, 120) as i64, u64_at(b, 128) as u32 * 1000)),
            tty: None,
            signing: signing(pid),
        })
    }
}

#[cfg(not(target_os = "macos"))]
mod sys {
    use std::collections::HashSet;

    use nightjar_proto::{ProcKey, Process};

    use super::Sock;

    pub fn is_root() -> bool {
        true
    }
    pub fn snapshot(_: i32) -> (HashSet<i32>, Vec<Sock>) {
        (HashSet::new(), vec![])
    }
    pub fn proc_key(_: i32) -> Option<ProcKey> {
        None
    }
    pub fn describe(_: i32, _: ProcKey) -> Option<Process> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nightjar_proto::Signing;

    fn tcp(pid: i32, local: &str, remote: Option<&str>) -> Sock {
        Sock { pid, proto: Proto::Tcp, local: local.parse().unwrap(), remote: remote.map(|r| r.parse().unwrap()) }
    }

    fn proc(pid: i32, ver: u64, path: &str) -> Process {
        Process {
            key: ProcKey::new(pid, ver),
            pid,
            ppid: 1,
            parent: None,
            responsible: None,
            path: path.into(),
            uid: 501,
            euid: 501,
            start_time: None,
            tty: None,
            signing: Signing { signing_id: Some("x".into()), ..Signing::default() },
        }
    }

    fn ev(actor: Process, body: Body) -> Event {
        Event { host: "h".into(), seq: 0, time: Utc::now(), actor, body }
    }

    #[test]
    fn loopback_pair_splits_into_listen_inbound_and_outbound() {
        let cur = vec![
            tcp(10, "127.0.0.1:8000", None),
            tcp(10, "127.0.0.1:8000", Some("127.0.0.1:50001")),
            tcp(20, "127.0.0.1:50001", Some("127.0.0.1:8000")),
        ];
        let got = diff(&HashSet::new(), &cur);
        let dirs: Vec<_> = got.iter().map(|(s, d)| (s.pid, *d)).collect();
        assert_eq!(dirs, vec![(10, Direction::Listen), (10, Direction::Inbound), (20, Direction::Outbound)]);
    }

    #[test]
    fn wildcard_listener_marks_accepted_sockets_inbound_on_any_address() {
        let cur = vec![tcp(10, "[::]:22", None), tcp(11, "192.168.1.5:22", Some("10.0.0.9:51000"))];
        let got = diff(&HashSet::new(), &cur);
        assert_eq!(got[1].1, Direction::Inbound, "an sshd child holds the accepted socket, not the listener");
    }

    #[test]
    fn only_new_sockets_are_reported_and_duplicates_collapse() {
        let old = tcp(20, "10.0.0.2:50001", Some("1.1.1.1:443"));
        let new = tcp(20, "10.0.0.2:50002", Some("1.1.1.1:443"));
        let seen: HashSet<Sock> = [old.clone()].into_iter().collect();
        let got = diff(&seen, &[old, new.clone(), new.clone()]);
        assert_eq!(got, vec![(new, Direction::Outbound)], "a dup'd fd shares one socket and is one event");
    }

    #[test]
    fn udp_is_listen_when_bound_and_outbound_when_connected() {
        let bound = Sock { pid: 5, proto: Proto::Udp, local: "0.0.0.0:5353".parse().unwrap(), remote: None };
        let conn =
            Sock { pid: 5, proto: Proto::Udp, local: "10.0.0.2:61000".parse().unwrap(), remote: Some("8.8.8.8:53".parse().unwrap()) };
        let got = diff(&HashSet::new(), &[bound, conn]);
        assert_eq!(got.iter().map(|(_, d)| *d).collect::<Vec<_>>(), vec![Direction::Listen, Direction::Outbound]);
    }

    #[test]
    fn mapped_ipv4_is_unwrapped_and_formatted_like_ipv4() {
        let ip: IpAddr = "::ffff:93.184.216.34".parse().unwrap();
        assert_eq!(unmap(ip).to_string(), "93.184.216.34");
        let s = tcp(1, "[::1]:9", Some("[2001:db8::1]:443"));
        let Body::Network { local, remote, protocol, direction } = body(&s, Direction::Outbound) else { panic!() };
        assert_eq!((local.as_str(), remote.as_str(), protocol.as_str()), ("[::1]:9", "[2001:db8::1]:443", "tcp"));
        assert_eq!(direction, Direction::Outbound);
        let Body::Network { remote, .. } = body(&tcp(1, "0.0.0.0:80", None), Direction::Listen) else { panic!() };
        assert_eq!(remote, "", "a listener has no peer");
    }

    #[test]
    fn observe_tracks_the_current_image_per_pid() {
        let mut p = NetPoller { host: "h".into(), own_pid: 0, seen: HashSet::new(), primed: false, known: HashMap::new() };
        let zsh = proc(100, 7, "/bin/zsh");
        let curl = proc(100, 8, "/usr/bin/curl");
        p.observe(&ev(zsh.clone(), Body::Exec { target: curl.clone(), args: vec![], cwd: None, script: None }));
        assert_eq!(p.known[&100], curl, "exec replaces the old image even though the actor is the old one");
        p.observe(&ev(curl.clone(), Body::Fork { child: proc(101, 1, "/usr/bin/curl") }));
        assert_eq!(p.known[&101].key, ProcKey::new(101, 1));
        p.observe(&ev(proc(101, 1, "/usr/bin/curl"), Body::Exit { status: 0, signal: None }));
        assert!(!p.known.contains_key(&101));
        assert_eq!(p.known[&100], curl);
    }
}
