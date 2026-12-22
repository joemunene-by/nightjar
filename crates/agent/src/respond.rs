//! Executes response actions from the server and reports each result back.

use std::ffi::{c_int, c_void};
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use chrono::{DateTime, Utc};
use nightjar_proto::{Action, ProcKey};

use crate::isolate;
use crate::report::Reporter;

const NIGHTJAR_DIR: &str = "/var/db/nightjar";
const PROTECTED_PREFIXES: &[&str] = &["/System", "/usr", "/bin", "/sbin", "/private/var/db/nightjar", "/var/db/nightjar"];

/// Isolation set before the last restart, if any. Returns whether the host is isolated.
pub fn restore_isolation() -> Result<bool> {
    isolate::restore(Path::new(NIGHTJAR_DIR))
}

pub struct Responder {
    pub own_pid: i32,
    pub es_pid: i32,
    pub server_url: String,
    pub spool: PathBuf,
    pub state_dir: PathBuf,
    /// Generate and validate the isolation ruleset but never load it.
    pub isolate_dry_run: bool,
    reporter: Reporter,
    /// Actions run concurrently, and an isolation that rolls back must not undo a later one.
    firewall: std::sync::Mutex<()>,
}

impl Responder {
    pub fn new(own_pid: i32, es_pid: i32, server_url: String, token: String, spool: PathBuf, isolate_dry_run: bool) -> Result<Self> {
        let reporter = Reporter::new(&server_url, token)?;
        Ok(Self {
            own_pid,
            es_pid,
            server_url,
            spool,
            state_dir: PathBuf::from(NIGHTJAR_DIR),
            isolate_dry_run,
            reporter,
            firewall: Default::default(),
        })
    }

    pub async fn handle(self: std::sync::Arc<Self>, action: Action) {
        let me = self.clone();
        self.reporter.run(action, move |a| me.execute(a)).await;
    }

    pub fn execute(&self, action: &Action) -> Result<String> {
        match action {
            Action::KillProcess { pid, key, start_time, .. } => self.kill(*pid, key, *start_time),
            Action::QuarantineFile { path, .. } => self.quarantine(Path::new(path)),
            Action::IsolateHost { allow, .. } => {
                let _one = self.firewall.lock().unwrap_or_else(|e| e.into_inner());
                isolate::isolate(&self.server_url, allow, &self.state_dir, self.isolate_dry_run)
            }
            Action::ReleaseHost { .. } => {
                let _one = self.firewall.lock().unwrap_or_else(|e| e.into_inner());
                isolate::release(&self.state_dir, self.isolate_dry_run)
            }
            Action::RestoreFile { sha256, path, .. } => self.restore(sha256, path),
        }
    }

    fn kill(&self, pid: i32, key: &ProcKey, start_time: Option<DateTime<Utc>>) -> Result<String> {
        let version = check_kill_target(pid, key, self.own_pid, self.es_pid)?;
        let live = live_identity(pid)?;
        verify_identity(pid, version, start_time, &live)?;
        // SAFETY: pid was checked above to be > 1, so this signals one process, never a group.
        if unsafe { kill(pid, SIGKILL) } != 0 {
            bail!("kill({pid}): {}", std::io::Error::last_os_error());
        }
        Ok(format!("sent SIGKILL to {} (pid {pid})", key.0))
    }

    fn own_files(&self) -> Vec<PathBuf> {
        let mut v = vec![self.state_dir.clone(), self.spool.clone()];
        v.extend(std::env::current_exe().ok());
        v.into_iter().map(|p| p.canonicalize().unwrap_or(p)).collect()
    }

    fn quarantine(&self, path: &Path) -> Result<String> {
        let real = check_quarantine_target(path, &self.own_files())?;
        let meta = std::fs::symlink_metadata(&real)?;
        let qdir = self.state_dir.join("quarantine");
        std::fs::create_dir_all(&qdir)?;
        std::fs::set_permissions(&qdir, std::fs::Permissions::from_mode(0o700))?;

        // Move first and hash the copy we hold, so the file cannot change between hash and move.
        let staged = qdir.join(format!(".incoming-{}", uuid::Uuid::new_v4()));
        move_file(&real, &staged)?;
        std::fs::set_permissions(&staged, std::fs::Permissions::from_mode(0o000))?;
        let digest = sha256_file(&staged)?;
        let dest = qdir.join(&digest);
        std::fs::rename(&staged, &dest)?;

        let entry = serde_json::json!({
            "original_path": path,
            "resolved_path": real,
            "uid": meta.uid(),
            "gid": meta.gid(),
            "mode": format!("{:o}", meta.mode() & 0o7777),
            "size": meta.len(),
            "sha256": digest,
            "quarantined": Utc::now().to_rfc3339(),
        });
        let sidecar = qdir.join(format!("{digest}.json"));
        let mut entries: Vec<serde_json::Value> =
            std::fs::read(&sidecar).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
        entries.push(entry);
        std::fs::write(&sidecar, serde_json::to_vec_pretty(&entries)?)?;
        std::fs::set_permissions(&sidecar, std::fs::Permissions::from_mode(0o600))?;
        Ok(format!("quarantined {} as {}", path.display(), dest.display()))
    }

    fn restore(&self, digest: &str, original: &str) -> Result<String> {
        let qdir = self.state_dir.join("quarantine");
        let rec = crate::held::find(&qdir, digest, original)?;
        let real = check_location(&rec.resolved, &self.own_files(), "restore")?;
        ensure!(real == rec.resolved, "{} now resolves to {}; restore refused", rec.resolved.display(), real.display());
        let held = qdir.join(digest);
        ensure!(sha256_file(&held)? == digest, "the quarantined copy no longer matches its digest");

        let mut out =
            std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(libc::O_NOFOLLOW).open(&real).map_err(
                |e| match e.kind() {
                    std::io::ErrorKind::AlreadyExists => {
                        anyhow::anyhow!("something already exists at {}; move it away and try again", real.display())
                    }
                    _ => anyhow::Error::new(e).context(format!("creating {}", real.display())),
                },
            )?;
        let written = (|| -> Result<()> {
            std::io::copy(&mut std::fs::File::open(&held)?, &mut out)?;
            std::os::unix::fs::fchown(&out, Some(rec.uid), Some(rec.gid))?;
            // After chown, which clears the setuid and setgid bits.
            out.set_permissions(std::fs::Permissions::from_mode(rec.mode))?;
            out.sync_all()?;
            Ok(())
        })();
        if let Err(e) = written {
            let _ = std::fs::remove_file(&real);
            return Err(e.context(format!("restoring {}", real.display())));
        }
        let msg = format!("restored {} (owner {}:{}, mode {:o})", real.display(), rec.uid, rec.gid, rec.mode);
        Ok(match crate::held::forget(&qdir, digest, rec) {
            Ok(()) => msg,
            Err(e) => format!("{msg}; the quarantined copy could not be removed: {e}"),
        })
    }
}

/// Static refusals that need no system calls. Returns the pidversion from the key.
pub fn check_kill_target(pid: i32, key: &ProcKey, own_pid: i32, es_pid: i32) -> Result<u64> {
    ensure!(pid > 1, "refusing to signal pid {pid}");
    ensure!(pid != own_pid, "refusing to kill the agent itself");
    ensure!(pid != es_pid, "refusing to kill the agent's eslogger");
    let (kp, kv) = key.0.split_once('.').context("key is not pid.version")?;
    ensure!(kp.parse::<i32>().ok() == Some(pid), "key {} does not name pid {pid}", key.0);
    kv.parse().with_context(|| format!("bad pidversion in {}", key.0))
}

#[derive(Debug, Clone, PartialEq)]
pub struct LiveIdentity {
    pub pid: i32,
    pub pidversion: u64,
    pub start_micros: i64,
}

/// pidversion is what Endpoint Security keys on and changes on every exec, so a match means
/// the same image; the start time check also catches a pid recycled by a new fork.
pub fn verify_identity(pid: i32, version: u64, start: Option<DateTime<Utc>>, live: &LiveIdentity) -> Result<()> {
    ensure!(live.pid == pid, "live token is for pid {}, not {pid}", live.pid);
    ensure!(
        live.pidversion == version,
        "pid {pid} now runs pidversion {} but the target was {version}: pid reused or image replaced, not killing",
        live.pidversion
    );
    if let Some(t) = start {
        let want = t.timestamp_micros();
        ensure!(
            (live.start_micros - want).abs() <= 1000,
            "pid {pid} started at {} but the target started at {}: pid reused, not killing",
            DateTime::from_timestamp_micros(live.start_micros).map(|d| d.to_rfc3339()).unwrap_or_default(),
            t.to_rfc3339()
        );
    }
    Ok(())
}

pub fn live_identity(pid: i32) -> Result<LiveIdentity> {
    let mut info = ProcBsdInfo::default();
    let size = std::mem::size_of::<ProcBsdInfo>() as c_int;
    // SAFETY: the buffer is a correctly sized, writable proc_bsdinfo.
    let n = unsafe { proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, (&mut info as *mut ProcBsdInfo).cast(), size) };
    ensure!(n == size, "pid {pid} is not running");

    let mut port: u32 = 0;
    // SAFETY: task_name_for_pid writes one port name; a name port grants no control over the task.
    let kr = unsafe { task_name_for_pid(mach_task_self_, pid, &mut port) };
    ensure!(kr == 0, "cannot read the audit token of pid {pid} (kern_return {kr}); is the agent root?");
    let mut token = [0u32; 8];
    let mut count: u32 = 8;
    // SAFETY: TASK_AUDIT_TOKEN fills exactly eight natural_t values.
    let kr = unsafe { task_info(port, TASK_AUDIT_TOKEN, token.as_mut_ptr(), &mut count) };
    // SAFETY: releasing the send right obtained above.
    unsafe { mach_port_deallocate(mach_task_self_, port) };
    ensure!(kr == 0 && count == 8, "task_info(TASK_AUDIT_TOKEN) for pid {pid} failed ({kr})");

    Ok(LiveIdentity {
        pid: token[5] as i32,
        pidversion: token[7] as u64,
        start_micros: info.pbi_start_tvsec as i64 * 1_000_000 + info.pbi_start_tvusec as i64,
    })
}

/// Resolves the path the way the kernel would and refuses anything that is not a plain file
/// outside system and agent locations. Returns the resolved path.
/// Resolves the folder and refuses system and agent locations. `verb` names the action in errors.
fn check_location(path: &Path, own: &[PathBuf], verb: &str) -> Result<PathBuf> {
    ensure!(path.is_absolute(), "path must be absolute");
    let name = path.file_name().context("path has no file name")?;
    let parent = path.parent().context("path has no parent")?;
    let real = parent.canonicalize().with_context(|| format!("resolving {}", parent.display()))?.join(name);
    for p in [path, real.as_path()] {
        for pre in PROTECTED_PREFIXES {
            ensure!(!p.starts_with(pre), "refusing to {verb} under {pre}");
        }
        for o in own {
            ensure!(!p.starts_with(o), "refusing to {verb} the agent's own files ({})", o.display());
        }
    }
    Ok(real)
}

pub fn check_quarantine_target(path: &Path, own: &[PathBuf]) -> Result<PathBuf> {
    let real = check_location(path, own, "quarantine")?;
    let meta = std::fs::symlink_metadata(&real).with_context(|| format!("{} not found", real.display()))?;
    ensure!(!meta.is_dir(), "refusing to quarantine a directory");
    ensure!(meta.file_type().is_file(), "refusing to quarantine a symlink or special file");
    Ok(real)
}

fn move_file(from: &Path, to: &Path) -> Result<()> {
    match std::fs::rename(from, to) {
        Ok(()) => Ok(()),
        Err(e) if e.raw_os_error() == Some(18) => {
            std::fs::copy(from, to)?;
            std::fs::remove_file(from)?;
            Ok(())
        }
        Err(e) => Err(e).with_context(|| format!("moving {}", from.display())),
    }
}

pub fn sha256_file(path: &Path) -> Result<String> {
    let mut f = std::fs::File::open(path)?;
    let mut ctx = [0u32; 26];
    let mut buf = vec![0u8; 1 << 16];
    let mut md = [0u8; 32];
    // SAFETY: ctx is the 104-byte CC_SHA256_CTX; buffers are valid for the lengths passed.
    unsafe {
        CC_SHA256_Init(ctx.as_mut_ptr().cast());
        loop {
            let n = f.read(&mut buf)?;
            if n == 0 {
                break;
            }
            CC_SHA256_Update(ctx.as_mut_ptr().cast(), buf.as_ptr().cast(), n as u32);
        }
        CC_SHA256_Final(md.as_mut_ptr(), ctx.as_mut_ptr().cast());
    }
    Ok(md.iter().map(|b| format!("{b:02x}")).collect())
}

const SIGKILL: c_int = 9;
const PROC_PIDTBSDINFO: c_int = 3;
const TASK_AUDIT_TOKEN: c_int = 15;

#[repr(C)]
#[derive(Default)]
struct ProcBsdInfo {
    pbi_flags: u32,
    pbi_status: u32,
    pbi_xstatus: u32,
    pbi_pid: u32,
    pbi_ppid: u32,
    pbi_uid: u32,
    pbi_gid: u32,
    pbi_ruid: u32,
    pbi_rgid: u32,
    pbi_svuid: u32,
    pbi_svgid: u32,
    rfu_1: u32,
    pbi_comm: [u8; 16],
    pbi_name: [[u8; 16]; 2],
    pbi_nfiles: u32,
    pbi_pgid: u32,
    pbi_pjobc: u32,
    e_tdev: u32,
    e_tpgid: u32,
    pbi_nice: i32,
    pbi_start_tvsec: u64,
    pbi_start_tvusec: u64,
}

unsafe extern "C" {
    fn kill(pid: c_int, sig: c_int) -> c_int;
    fn proc_pidinfo(pid: c_int, flavor: c_int, arg: u64, buffer: *mut c_void, size: c_int) -> c_int;
    static mach_task_self_: u32;
    fn task_name_for_pid(target: u32, pid: c_int, tn: *mut u32) -> c_int;
    fn task_info(task: u32, flavor: c_int, info: *mut u32, count: *mut u32) -> c_int;
    fn mach_port_deallocate(task: u32, name: u32) -> c_int;
    fn CC_SHA256_Init(ctx: *mut c_void) -> c_int;
    fn CC_SHA256_Update(ctx: *mut c_void, data: *const c_void, len: u32) -> c_int;
    fn CC_SHA256_Final(md: *mut u8, ctx: *mut c_void) -> c_int;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(s: &str) -> ProcKey {
        ProcKey(s.into())
    }

    #[test]
    fn kill_refuses_init_self_eslogger_and_mismatched_keys() {
        let (own, es) = (500, 501);
        for pid in [-1, 0, 1] {
            assert!(check_kill_target(pid, &key(&format!("{pid}.1")), own, es).is_err(), "pid {pid}");
        }
        assert!(check_kill_target(own, &key("500.3"), own, es).unwrap_err().to_string().contains("agent itself"));
        assert!(check_kill_target(es, &key("501.3"), own, es).unwrap_err().to_string().contains("eslogger"));
        assert!(check_kill_target(900, &key("901.3"), own, es).is_err(), "key for another pid");
        assert!(check_kill_target(900, &key("900"), own, es).is_err());
        assert_eq!(check_kill_target(900, &key("900.42"), own, es).unwrap(), 42);
    }

    #[test]
    fn pid_reuse_is_refused_by_version_or_start_time() {
        let start = DateTime::from_timestamp(1_766_000_000, 250_000_000).unwrap();
        let live = LiveIdentity { pid: 900, pidversion: 42, start_micros: start.timestamp_micros() };
        assert!(verify_identity(900, 42, Some(start), &live).is_ok());
        assert!(verify_identity(900, 42, None, &live).is_ok());
        let e = verify_identity(900, 41, Some(start), &live).unwrap_err().to_string();
        assert!(e.contains("pid reused"), "{e}");
        let later = start + chrono::Duration::seconds(3);
        assert!(verify_identity(900, 42, Some(later), &live).unwrap_err().to_string().contains("pid reused"));
        let other = LiveIdentity { pid: 901, ..live };
        assert!(verify_identity(900, 42, None, &other).is_err());
    }

    #[test]
    fn live_identity_reads_a_real_child() {
        let mut child = std::process::Command::new("/bin/sleep").arg("30").spawn().unwrap();
        let pid = child.id() as i32;
        let info = live_identity(pid);
        let _ = child.kill();
        let _ = child.wait();
        match info {
            Ok(id) => {
                assert_eq!(id.pid, pid);
                assert!(id.pidversion > 0);
                let now = Utc::now().timestamp_micros();
                assert!((now - id.start_micros).abs() < 60_000_000, "start time is recent");
            }
            // task_name_for_pid needs root on some systems; the live run covers that path.
            Err(e) => assert!(e.to_string().contains("audit token"), "{e}"),
        }
        assert!(live_identity(pid).is_err(), "a reaped pid has no live identity");
    }

    /// Needs root: `sudo <test binary> --ignored live_kill`.
    #[test]
    #[ignore]
    fn live_kill_guard_refuses_a_stale_key_and_kills_the_real_one() {
        let mut child = std::process::Command::new("/bin/sleep").arg("60").spawn().unwrap();
        let pid = child.id() as i32;
        let live = live_identity(pid).expect("root can read the audit token");
        let start = DateTime::from_timestamp_micros(live.start_micros).unwrap();
        let r = Responder::new(
            std::process::id() as i32,
            -1,
            "http://127.0.0.1:9".into(),
            "t".into(),
            PathBuf::from("/nonexistent"),
            true,
        )
        .unwrap();

        let stale = ProcKey::new(pid, live.pidversion - 1);
        let e = r.kill(pid, &stale, Some(start)).unwrap_err().to_string();
        assert!(e.contains("pid reused"), "{e}");
        let e = r.kill(pid, &ProcKey::new(pid, live.pidversion), Some(start - chrono::Duration::seconds(5))).unwrap_err();
        assert!(e.to_string().contains("pid reused"), "{e}");
        assert!(child.try_wait().unwrap().is_none(), "refusals must leave the process running");

        r.kill(pid, &ProcKey::new(pid, live.pidversion), Some(start)).unwrap();
        let status = child.wait().unwrap();
        assert_eq!(std::os::unix::process::ExitStatusExt::signal(&status), Some(9));
    }

    fn scratch() -> PathBuf {
        let d = std::env::temp_dir().join(format!("nj-respond-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    const ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    #[test]
    fn restore_puts_the_file_back_once_and_never_over_another() {
        let d = scratch();
        let mut r =
            Responder::new(std::process::id() as i32, -1, "http://127.0.0.1:9".into(), "t".into(), d.join("spool"), true).unwrap();
        r.state_dir = d.join("state");
        let f = d.join("payload");
        let p = f.to_str().unwrap();
        // Quarantine itself needs root to hash the locked copy, so its result is laid out by hand.
        let q = d.join("state/quarantine");
        std::fs::create_dir_all(&q).unwrap();
        std::fs::write(q.join(ABC), b"abc").unwrap();
        let me = d.metadata().unwrap();
        let record = serde_json::json!([{ "original_path": p, "resolved_path": d.canonicalize().unwrap().join("payload"),
            "uid": me.uid(), "gid": me.gid(), "mode": "4755", "sha256": ABC }]);
        std::fs::write(q.join(format!("{ABC}.json")), record.to_string()).unwrap();

        std::fs::write(&f, b"new").unwrap();
        assert!(r.restore(ABC, p).unwrap_err().to_string().contains("already exists"));
        assert_eq!(std::fs::read(&f).unwrap(), b"new");
        std::fs::remove_file(&f).unwrap();
        let elsewhere = d.join("elsewhere");
        std::os::unix::fs::symlink(&elsewhere, &f).unwrap();
        assert!(r.restore(ABC, p).is_err());
        assert!(!elsewhere.exists(), "a symlink at the path is never followed");
        std::fs::remove_file(&f).unwrap();

        let held = q.join(ABC);
        std::fs::write(&held, b"abd").unwrap();
        assert!(r.restore(ABC, p).unwrap_err().to_string().contains("no longer matches"));
        assert!(!f.exists());
        std::fs::write(&held, b"abc").unwrap();
        assert!(r.restore(ABC, "/tmp/other").unwrap_err().to_string().contains("not quarantined from"));

        let msg = r.restore(ABC, p).unwrap();
        assert!(msg.contains("mode 4755"), "{msg}");
        assert_eq!(std::fs::read(&f).unwrap(), b"abc");
        assert_eq!(f.metadata().unwrap().mode() & 0o7777, 0o4755, "setuid survives the chown");
        assert_eq!(std::fs::read_dir(d.join("state/quarantine")).unwrap().count(), 0);
        assert!(r.restore(ABC, p).unwrap_err().to_string().contains("no file with that digest"));
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn quarantine_refuses_system_dirs_links_and_own_files() {
        let d = scratch();
        let own = vec![d.join("agent").canonicalize().unwrap_or(d.join("agent"))];
        for p in
            ["/bin/ls", "/usr/bin/curl", "/sbin/launchd", "/System/Library/CoreServices/SystemVersion.plist", "/var/db/nightjar/x"]
        {
            assert!(check_quarantine_target(Path::new(p), &own).is_err(), "{p}");
        }
        assert!(check_quarantine_target(Path::new("relative/file"), &own).is_err());
        assert!(check_quarantine_target(&d, &own).unwrap_err().to_string().contains("directory"));

        let f = d.join("payload");
        std::fs::write(&f, b"x").unwrap();
        let real = check_quarantine_target(&f, &own).unwrap();
        assert!(real.ends_with("payload"));

        std::os::unix::fs::symlink("/bin/ls", d.join("link")).unwrap();
        assert!(check_quarantine_target(&d.join("link"), &own).unwrap_err().to_string().contains("symlink"));

        std::fs::create_dir_all(d.join("agent")).unwrap();
        std::fs::write(d.join("agent/spooled"), b"x").unwrap();
        let own = vec![d.join("agent").canonicalize().unwrap()];
        assert!(check_quarantine_target(&d.join("agent/spooled"), &own).unwrap_err().to_string().contains("own files"));
        assert!(check_quarantine_target(&d.join("agent/../agent/spooled"), &own).is_err(), "dot-dot cannot escape");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn sha256_matches_known_vector() {
        let d = scratch();
        let f = d.join("abc");
        std::fs::write(&f, b"abc").unwrap();
        assert_eq!(sha256_file(&f).unwrap(), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        std::fs::remove_dir_all(&d).unwrap();
    }
}
