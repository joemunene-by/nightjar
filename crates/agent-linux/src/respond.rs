//! Carries out response actions from the server: kill, quarantine, restore, isolate and release.

use std::ffi::{CString, OsStr};
use std::fs::File;
use std::io::{Read, Seek};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result, bail, ensure};
use chrono::Utc;
use nightjar_proto::{Action, ProcKey};

use crate::isolate;
use crate::report::Reporter;

const STATE_DIR: &str = "/var/lib/nightjar";
/// Named in packaging/linux/nightjar-isolation.service too.
const ISOLATION_FILE: &str = "isolation.nft";
const PROTECTED_PREFIXES: &[&str] =
    &["/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32", "/boot", "/proc", "/sys", "/dev", STATE_DIR];
/// Losing one of these locks everyone out or stops the machine from booting. The rest of /etc
/// stays allowed because cron entries, units and ld.so.preload there are what attackers write.
const PROTECTED_ETC: &[&str] = &[
    "/etc/passwd",
    "/etc/shadow",
    "/etc/group",
    "/etc/gshadow",
    "/etc/sudoers",
    "/etc/fstab",
    "/etc/nsswitch.conf",
    "/etc/ld.so.cache",
    "/etc/pam.conf",
    "/etc/pam.d",
];
const EXIT_WAIT_MS: i32 = 2000;
const PF_KTHREAD: u64 = 0x0020_0000;

/// Isolation set before the last restart, if any. Returns whether the host is isolated.
pub fn restore_isolation() -> Result<bool> {
    isolate::restore(&Path::new(STATE_DIR).join(ISOLATION_FILE))
}

pub struct Responder {
    own_pid: i32,
    spool: PathBuf,
    state_dir: PathBuf,
    reporter: Reporter,
    server_url: String,
    isolate_dry_run: bool,
    /// Actions run concurrently, and an isolation that rolls back must not undo a later one.
    firewall: Mutex<()>,
}

impl Responder {
    pub fn new(server_url: &str, token: String, spool: PathBuf, isolate_dry_run: bool) -> Result<Self> {
        Ok(Self {
            own_pid: std::process::id() as i32,
            spool,
            state_dir: STATE_DIR.into(),
            reporter: Reporter::new(server_url, token)?,
            server_url: server_url.to_string(),
            isolate_dry_run,
            firewall: Mutex::new(()),
        })
    }

    pub async fn handle(self: Arc<Self>, action: Action) {
        let me = self.clone();
        self.reporter.run(action, move |a| me.execute(a)).await;
    }

    fn execute(&self, action: &Action) -> Result<String> {
        match action {
            Action::KillProcess { pid, key, .. } => self.kill(*pid, key),
            Action::QuarantineFile { path, .. } => self.quarantine(Path::new(path)),
            Action::IsolateHost { allow, .. } => {
                let _one = self.firewall.lock().unwrap_or_else(|e| e.into_inner());
                isolate::isolate(&self.server_url, allow, self.isolate_dry_run, &self.state_dir.join(ISOLATION_FILE))
            }
            Action::ReleaseHost { .. } => {
                let _one = self.firewall.lock().unwrap_or_else(|e| e.into_inner());
                isolate::release(self.isolate_dry_run, &self.state_dir.join(ISOLATION_FILE))
            }
            Action::RestoreFile { sha256, path, .. } => self.restore(sha256, path),
        }
    }

    /// The pidfd is opened before the identity check, so it either names the checked process or a
    /// dead one, and the signal can never reach a later process that was given the same pid.
    fn kill(&self, pid: i32, key: &ProcKey) -> Result<String> {
        let start = check_kill_target(pid, key, self.own_pid)?;
        let fd = pidfd_open(pid)?;
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).with_context(|| format!("pid {pid} is not running"))?;
        let stat = parse_stat(&stat).with_context(|| format!("unreadable /proc/{pid}/stat"))?;
        verify_identity(pid, start, &stat, ticks_per_second())?;
        pidfd_kill(&fd).with_context(|| format!("killing pid {pid}"))?;
        ensure!(
            wait_exit(&fd, EXIT_WAIT_MS),
            "sent SIGKILL to {} but it has not exited after {EXIT_WAIT_MS} ms; it may be blocked in the kernel",
            key.0
        );
        Ok(format!("killed {} (pid {pid})", key.0))
    }

    fn own_files(&self) -> Vec<PathBuf> {
        let mut v = vec![self.state_dir.clone(), self.spool.clone()];
        v.extend(std::env::current_exe().ok());
        v.into_iter().map(|p| p.canonicalize().unwrap_or(p)).collect()
    }

    /// Works through a descriptor of the parent folder, so swapping a folder for a symlink while
    /// this runs cannot redirect it to another file.
    fn quarantine(&self, path: &Path) -> Result<String> {
        let real = check_quarantine_path(path, &self.own_files())?;
        let (parent, name) = (real.parent().context("path has no parent")?, real.file_name().context("path has no file name")?);
        let dir = open_dir(parent)?;
        let mut src = open_regular(&dir, name).with_context(|| format!("cannot quarantine {}", real.display()))?;
        let meta = src.metadata()?;

        let qdir = self.state_dir.join("quarantine");
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(&qdir)?;
        std::fs::set_permissions(&qdir, std::fs::Permissions::from_mode(0o700))?;
        let staged = Staged(qdir.join(format!(".incoming-{}", uuid::Uuid::new_v4())));
        let mut held = take(&dir, name, &mut src, &staged.0)?;
        held.set_permissions(std::fs::Permissions::from_mode(0o000))?;
        let digest = sha256(&mut held)?;

        // Written before the final rename so a held file always has a record of where it came from.
        let sidecar = qdir.join(format!("{digest}.json"));
        let mut entries: Vec<serde_json::Value> =
            std::fs::read(&sidecar).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
        entries.push(serde_json::json!({
            "original_path": path,
            "resolved_path": real,
            "uid": meta.uid(),
            "gid": meta.gid(),
            "mode": format!("{:o}", meta.mode() & 0o7777),
            "size": meta.len(),
            "sha256": digest,
            "quarantined": Utc::now().to_rfc3339(),
        }));
        std::fs::write(&sidecar, serde_json::to_vec_pretty(&entries)?)?;
        std::fs::set_permissions(&sidecar, std::fs::Permissions::from_mode(0o600))?;
        let dest = qdir.join(&digest);
        std::fs::rename(&staged.0, &dest)?;

        let links = match meta.nlink() {
            0 | 1 => String::new(),
            n => format!("; {} other hard links to it remain", n - 1),
        };
        Ok(format!("quarantined {} as {}{links}", path.display(), dest.display()))
    }

    /// Creates the file through a descriptor of its folder and never over an existing name, so
    /// neither a symlink nor a file planted at the path can redirect what root writes.
    fn restore(&self, digest: &str, original: &str) -> Result<String> {
        let qdir = self.state_dir.join("quarantine");
        let rec = crate::held::find(&qdir, digest, original)?;
        let real = check_location(&rec.resolved, &self.own_files(), "restore")?;
        ensure!(real == rec.resolved, "{} now resolves to {}; restore refused", rec.resolved.display(), real.display());
        let mut src = File::open(qdir.join(digest))?;
        ensure!(sha256(&mut src)? == digest, "the quarantined copy no longer matches its digest");
        src.rewind()?;

        let (parent, name) = (real.parent().context("path has no parent")?, real.file_name().context("path has no file name")?);
        let dir = open_dir(parent)?;
        let mut out = create_new_at(&dir, name).map_err(|e| match e.raw_os_error() {
            Some(libc::EEXIST) => anyhow::anyhow!("something already exists at {}; move it away and try again", real.display()),
            _ => anyhow::Error::new(e).context(format!("creating {}", real.display())),
        })?;
        let written = (|| -> Result<()> {
            std::io::copy(&mut src, &mut out)?;
            std::os::unix::fs::fchown(&out, Some(rec.uid), Some(rec.gid))?;
            // After chown, which clears the setuid and setgid bits.
            out.set_permissions(std::fs::Permissions::from_mode(rec.mode))?;
            out.sync_all()?;
            Ok(())
        })();
        if let Err(e) = written {
            let c = CString::new(name.as_bytes())?;
            // SAFETY: valid descriptor and NUL-terminated name.
            unsafe { libc::unlinkat(dir.as_raw_fd(), c.as_ptr(), 0) };
            return Err(e.context(format!("restoring {}", real.display())));
        }
        let msg = format!("restored {} (owner {}:{}, mode {:o})", real.display(), rec.uid, rec.gid, rec.mode);
        Ok(match crate::held::forget(&qdir, digest, rec) {
            Ok(()) => msg,
            Err(e) => format!("{msg}; the quarantined copy could not be removed: {e}"),
        })
    }
}

fn create_new_at(dir: &File, name: &OsStr) -> std::io::Result<File> {
    let c = CString::new(name.as_bytes())?;
    let flags = libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    // SAFETY: a valid directory descriptor, a NUL-terminated name and a mode for O_CREAT.
    let fd = unsafe { libc::openat(dir.as_raw_fd(), c.as_ptr(), flags, 0o600 as libc::c_uint) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: openat returned a new descriptor that nothing else owns.
    Ok(unsafe { File::from_raw_fd(fd) })
}

/// Removes a half-finished copy when quarantine fails. After success the path no longer exists.
struct Staged(PathBuf);

impl Drop for Staged {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Static refusals that need no system calls. Returns the start time in the key.
fn check_kill_target(pid: i32, key: &ProcKey, own_pid: i32) -> Result<u64> {
    ensure!(pid > 1, "refusing to signal pid {pid}");
    ensure!(pid != own_pid, "refusing to kill the agent itself");
    let (kp, ks) = key.0.split_once('.').context("key is not pid.start")?;
    ensure!(kp.parse::<i32>().ok() == Some(pid), "key {} does not name pid {pid}", key.0);
    ks.parse().with_context(|| format!("bad start time in {}", key.0))
}

#[derive(Debug, PartialEq)]
struct Stat {
    state: char,
    flags: u64,
    start_ticks: u64,
}

fn parse_stat(s: &str) -> Option<Stat> {
    // The command name is in parentheses and may itself contain spaces and parentheses.
    let f: Vec<&str> = s[s.rfind(')')? + 1..].split_whitespace().collect();
    Some(Stat { state: f.first()?.chars().next()?, flags: f.get(6)?.parse().ok()?, start_ticks: f.get(19)?.parse().ok()? })
}

/// The key holds nanoseconds since boot; /proc shows the same clock rounded down to ticks.
fn verify_identity(pid: i32, start_ns: u64, stat: &Stat, hz: u64) -> Result<()> {
    ensure!(
        stat.start_ticks == start_ns / (1_000_000_000 / hz),
        "pid {pid} now belongs to a process with a different start time: pid reused, not killing"
    );
    ensure!(stat.flags & PF_KTHREAD == 0, "pid {pid} is a kernel thread");
    ensure!(!matches!(stat.state, 'Z' | 'X'), "pid {pid} has already exited");
    Ok(())
}

fn check_quarantine_path(path: &Path, own: &[PathBuf]) -> Result<PathBuf> {
    check_location(path, own, "quarantine")
}

/// Resolves the folder the way the kernel would and refuses system and agent locations.
fn check_location(path: &Path, own: &[PathBuf], verb: &str) -> Result<PathBuf> {
    ensure!(path.is_absolute(), "path must be absolute");
    let name = path.file_name().context("path has no file name")?;
    let parent = path.parent().context("path has no parent")?;
    let real = parent.canonicalize().with_context(|| format!("resolving {}", parent.display()))?.join(name);
    for p in [path, real.as_path()] {
        for pre in PROTECTED_PREFIXES.iter().chain(PROTECTED_ETC) {
            ensure!(!p.starts_with(pre) || p.starts_with("/dev/shm"), "refusing to {verb} under {pre}");
        }
        for o in own {
            ensure!(!p.starts_with(o), "refusing to {verb} the agent's own files ({})", o.display());
        }
    }
    Ok(real)
}

fn open_dir(path: &Path) -> Result<File> {
    let dir = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(path)
        .with_context(|| format!("opening {}", path.display()))?;
    let opened = std::fs::read_link(format!("/proc/self/fd/{}", dir.as_raw_fd()))?;
    ensure!(opened == path, "{} changed while it was being opened", path.display());
    Ok(dir)
}

fn open_regular(dir: &File, name: &OsStr) -> Result<File> {
    // Checked before opening because opening a device or fifo can have side effects.
    let st = stat_at(dir, name)?;
    match st.st_mode & libc::S_IFMT {
        libc::S_IFREG => {}
        libc::S_IFDIR => bail!("it is a directory"),
        _ => bail!("it is a symlink or special file"),
    }
    let c = CString::new(name.as_bytes())?;
    let flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC;
    // SAFETY: a valid directory descriptor and a NUL-terminated name.
    let fd = unsafe { libc::openat(dir.as_raw_fd(), c.as_ptr(), flags) };
    ensure!(fd >= 0, std::io::Error::last_os_error());
    // SAFETY: openat returned a new descriptor that nothing else owns.
    let f = unsafe { File::from_raw_fd(fd) };
    ensure!(f.metadata()?.is_file(), "it is a symlink or special file");
    Ok(f)
}

fn stat_at(dir: &File, name: &OsStr) -> Result<libc::stat> {
    let c = CString::new(name.as_bytes())?;
    // SAFETY: stat is plain data, so zeroed memory is a valid value for fstatat to overwrite.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: valid descriptor, NUL-terminated name and a writable stat buffer.
    let rc = unsafe { libc::fstatat(dir.as_raw_fd(), c.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) };
    ensure!(rc == 0, std::io::Error::last_os_error());
    Ok(st)
}

/// Moves the opened file to `staged` and returns a handle to what is now held there.
fn take(dir: &File, name: &OsStr, src: &mut File, staged: &Path) -> Result<File> {
    let meta = src.metadata()?;
    let c_name = CString::new(name.as_bytes())?;
    let c_staged = CString::new(staged.as_os_str().as_bytes())?;
    let same = |dev: u64, ino: u64| dev == meta.dev() && ino == meta.ino();

    // A hard-linked file is copied: moving it would carry the permission change below to every
    // other link, and one of those could be a system binary.
    if meta.nlink() <= 1 {
        // SAFETY: valid descriptors and NUL-terminated paths.
        if unsafe { libc::renameat(dir.as_raw_fd(), c_name.as_ptr(), libc::AT_FDCWD, c_staged.as_ptr()) } == 0 {
            let got = std::fs::symlink_metadata(staged)?;
            if !same(got.dev(), got.ino()) {
                // musl, used for the static release builds, has no renameat2 function.
                // SAFETY: as above, with the two paths swapped.
                let rc = unsafe {
                    libc::syscall(
                        libc::SYS_renameat2,
                        libc::AT_FDCWD,
                        c_staged.as_ptr(),
                        dir.as_raw_fd(),
                        c_name.as_ptr(),
                        libc::RENAME_NOREPLACE,
                    )
                };
                ensure!(rc == 0, "the file was replaced while it was being moved, and the replacement could not be put back");
                bail!("the file was replaced while it was being moved");
            }
            return Ok(src.try_clone()?);
        }
        let e = std::io::Error::last_os_error();
        ensure!(e.raw_os_error() == Some(libc::EXDEV), "moving {}: {e}", name.to_string_lossy());
    }

    let mut out = std::fs::OpenOptions::new().read(true).write(true).create_new(true).mode(0o600).open(staged)?;
    std::io::copy(src, &mut out)?;
    out.sync_all()?;
    let now = stat_at(dir, name)?;
    ensure!(same(now.st_dev, now.st_ino), "the file was replaced while it was being copied");
    // SAFETY: valid descriptor and NUL-terminated name.
    let rc = unsafe { libc::unlinkat(dir.as_raw_fd(), c_name.as_ptr(), 0) };
    ensure!(rc == 0, "removing {}: {}", name.to_string_lossy(), std::io::Error::last_os_error());
    Ok(out)
}

fn sha256(f: &mut File) -> Result<String> {
    f.rewind()?;
    let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
    let mut buf = vec![0u8; 1 << 16];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        ctx.update(&buf[..n]);
    }
    Ok(ctx.finish().as_ref().iter().map(|b| format!("{b:02x}")).collect())
}

fn ticks_per_second() -> u64 {
    // SAFETY: sysconf only reads its argument.
    u64::try_from(unsafe { libc::sysconf(libc::_SC_CLK_TCK) }).ok().filter(|&h| h > 0).unwrap_or(100)
}

fn pidfd_open(pid: i32) -> Result<OwnedFd> {
    // SAFETY: pidfd_open takes a pid and flags and touches no memory of ours.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
    if fd < 0 {
        let e = std::io::Error::last_os_error();
        match e.raw_os_error() {
            Some(libc::ESRCH) => bail!("pid {pid} is not running"),
            _ => bail!("pidfd_open({pid}): {e}"),
        }
    }
    // SAFETY: the call returned a new descriptor that nothing else owns.
    Ok(unsafe { OwnedFd::from_raw_fd(fd as RawFd) })
}

fn pidfd_kill(fd: &OwnedFd) -> Result<()> {
    let none = std::ptr::null::<libc::siginfo_t>();
    // SAFETY: a valid pidfd; a null siginfo asks for the same signal kill(2) would send.
    let rc = unsafe { libc::syscall(libc::SYS_pidfd_send_signal, fd.as_raw_fd(), libc::SIGKILL, none, 0) };
    ensure!(rc == 0, std::io::Error::last_os_error());
    Ok(())
}

/// A pidfd becomes readable when its process exits.
fn wait_exit(fd: &OwnedFd, timeout_ms: i32) -> bool {
    let mut p = libc::pollfd { fd: fd.as_raw_fd(), events: libc::POLLIN, revents: 0 };
    // SAFETY: one valid pollfd.
    unsafe { libc::poll(&mut p, 1, timeout_ms) == 1 }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::process::ExitStatusExt;
    use std::process::{Child, Command};

    fn responder(dir: &Path) -> Responder {
        let mut r = Responder::new("http://127.0.0.1:9", "t".into(), dir.join("spool"), true).unwrap();
        r.state_dir = dir.join("state");
        r
    }

    fn scratch_in(base: &Path) -> PathBuf {
        let d = base.join(format!("nj-respond-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&d).unwrap();
        d.canonicalize().unwrap()
    }

    fn scratch() -> PathBuf {
        scratch_in(&std::env::temp_dir())
    }

    fn sleeper() -> (Child, i32, u64) {
        let c = Command::new("sleep").arg("60").spawn().unwrap();
        let pid = c.id() as i32;
        let s = parse_stat(&std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap()).unwrap();
        (c, pid, s.start_ticks * (1_000_000_000 / ticks_per_second()))
    }

    fn err(r: Result<String>) -> String {
        format!("{:#}", r.unwrap_err())
    }

    #[test]
    fn kill_refuses_init_itself_and_mismatched_keys() {
        for pid in [-1, 0, 1] {
            assert!(check_kill_target(pid, &ProcKey(format!("{pid}.1")), 500).is_err(), "pid {pid}");
        }
        assert!(check_kill_target(500, &ProcKey("500.3".into()), 500).unwrap_err().to_string().contains("agent itself"));
        assert!(check_kill_target(900, &ProcKey("901.3".into()), 500).is_err(), "key for another pid");
        assert!(check_kill_target(900, &ProcKey("900".into()), 500).is_err());
        assert_eq!(check_kill_target(900, &ProcKey("900.42".into()), 500).unwrap(), 42);
    }

    #[test]
    fn stat_parsing_survives_a_hostile_command_name() {
        let tail = "S 1 900 900 0 -1 4194304 1 2 3 4 5 6 7 8 20 0 1 0 5551234 999 1";
        let want = Stat { state: 'S', flags: 4194304, start_ticks: 5551234 };
        assert_eq!(parse_stat(&format!("900 (sleep) {tail}")), Some(want));
        assert_eq!(parse_stat(&format!("900 (a) Z 1 (b c) {tail}")).unwrap().start_ticks, 5551234);
        assert_eq!(parse_stat("900 (sleep"), None);
        assert_eq!(parse_stat("900 (sleep) S 1"), None);
    }

    #[test]
    fn identity_check_refuses_reused_pids_kernel_threads_and_zombies() {
        let live = |state, flags| Stat { state, flags, start_ticks: 5551234 };
        let start = 55_512_349_999_999;
        assert!(verify_identity(900, start, &live('S', 0), 100).is_ok(), "rounds down to the same tick");
        assert!(verify_identity(900, start + 1, &live('S', 0), 100).unwrap_err().to_string().contains("pid reused"));
        assert!(verify_identity(900, start, &live('S', PF_KTHREAD), 100).unwrap_err().to_string().contains("kernel thread"));
        assert!(verify_identity(900, start, &live('Z', 0), 100).unwrap_err().to_string().contains("exited"));
    }

    #[test]
    fn kill_spares_a_stale_target_and_kills_the_real_one() {
        let d = scratch();
        let r = responder(&d);
        let (mut child, pid, start) = sleeper();
        let stale = ProcKey::new(pid, start - 1_000_000_000);
        assert!(err(r.kill(pid, &stale)).contains("pid reused"));
        assert!(child.try_wait().unwrap().is_none(), "a refusal leaves the process running");

        let key = ProcKey::new(pid, start);
        r.kill(pid, &key).unwrap();
        assert!(err(r.kill(pid, &key)).contains("already exited"), "unreaped");
        assert_eq!(child.wait().unwrap().signal(), Some(9));
        assert!(err(r.kill(pid, &key)).contains("not running"));
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn quarantine_refuses_system_files_links_and_its_own() {
        let d = scratch();
        let r = responder(&d);
        for p in ["/usr/bin/env", "/bin/sh", "/lib/x", "/dev/null", "/proc/1/exe", "/etc/passwd", "/etc/pam.d/sudo", STATE_DIR] {
            assert!(err(r.quarantine(Path::new(p))).contains("refusing"), "{p}");
        }
        assert!(check_quarantine_path(Path::new("/etc/ld.so.preload"), &[]).is_ok(), "attackers write this one");
        assert!(err(r.quarantine(Path::new("relative"))).contains("absolute"));
        assert!(err(r.quarantine(&d)).contains("directory"));
        assert!(err(r.quarantine(&std::env::current_exe().unwrap())).contains("own files"));

        std::os::unix::fs::symlink("/etc/passwd", d.join("link")).unwrap();
        assert!(err(r.quarantine(&d.join("link"))).contains("symlink"));
        std::os::unix::fs::symlink("/usr/bin", d.join("dirlink")).unwrap();
        assert!(err(r.quarantine(&d.join("dirlink/env"))).contains("refusing"));
        std::fs::create_dir_all(d.join("spool")).unwrap();
        std::fs::write(d.join("spool/batch"), b"x").unwrap();
        assert!(err(r.quarantine(&d.join("spool/../spool/batch"))).contains("own files"));
        std::fs::remove_dir_all(&d).unwrap();
    }

    const ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    fn held(d: &Path) -> (PathBuf, serde_json::Value) {
        let q = d.join("state/quarantine");
        let left: Vec<_> = std::fs::read_dir(&q).unwrap().map(|e| e.unwrap().file_name()).collect();
        assert_eq!(left.len(), 2, "the file and its record, nothing half finished: {left:?}");
        (q.join(ABC), serde_json::from_slice(&std::fs::read(q.join(format!("{ABC}.json"))).unwrap()).unwrap())
    }

    #[test]
    fn quarantine_moves_locks_and_records_the_file() {
        // /dev/shm is another filesystem, which takes the copy path instead of the rename.
        for base in [std::env::temp_dir(), "/dev/shm".into()] {
            let d = scratch();
            let src = scratch_in(&base);
            let f = src.join("payload");
            std::fs::write(&f, b"abc").unwrap();
            std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o4755)).unwrap();
            responder(&d).quarantine(&f).unwrap();
            assert!(!f.exists());
            let (file, log) = held(&d);
            let m = file.metadata().unwrap();
            assert_eq!((m.mode() & 0o7777, m.len()), (0, 3), "the setuid and execute bits are gone");
            assert_eq!(log[0]["mode"], "4755");
            assert_eq!(log[0]["resolved_path"], f.to_str().unwrap());
            std::fs::remove_dir_all(&d).unwrap();
            std::fs::remove_dir_all(&src).unwrap();
        }
    }

    #[test]
    fn restore_puts_the_file_back_once_and_never_over_another() {
        let d = scratch();
        let r = responder(&d);
        let f = d.join("payload");
        let p = f.to_str().unwrap();
        std::fs::write(&f, b"abc").unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o4755)).unwrap();
        r.quarantine(&f).unwrap();
        // Root reads the locked copy regardless of its mode; the tests run unprivileged.
        let (held, _) = held(&d);
        std::fs::set_permissions(&held, std::fs::Permissions::from_mode(0o600)).unwrap();

        std::fs::write(&f, b"new").unwrap();
        let e = err(r.restore(ABC, p));
        assert!(e.contains("already exists"), "{e}");
        assert_eq!(std::fs::read(&f).unwrap(), b"new");
        std::fs::remove_file(&f).unwrap();
        let elsewhere = d.join("elsewhere");
        std::os::unix::fs::symlink(&elsewhere, &f).unwrap();
        assert!(r.restore(ABC, p).is_err());
        assert!(!elsewhere.exists(), "a symlink at the path is never followed");
        std::fs::remove_file(&f).unwrap();

        std::fs::write(&held, b"abd").unwrap();
        let e = err(r.restore(ABC, p));
        assert!(e.contains("no longer matches"), "{e}");
        assert!(!f.exists());
        std::fs::write(&held, b"abc").unwrap();
        assert!(err(r.restore(ABC, "/tmp/other")).contains("not quarantined from"));

        let msg = r.restore(ABC, p).unwrap();
        assert!(msg.contains("mode 4755"), "{msg}");
        assert_eq!(std::fs::read(&f).unwrap(), b"abc");
        assert_eq!(f.metadata().unwrap().mode() & 0o7777, 0o4755, "setuid survives the chown");
        assert_eq!(std::fs::read_dir(d.join("state/quarantine")).unwrap().count(), 0);
        assert!(err(r.restore(ABC, p)).contains("no file with that digest"));
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn quarantine_leaves_other_hard_links_untouched() {
        let d = scratch();
        let (f, other) = (d.join("payload"), d.join("other"));
        std::fs::write(&f, b"abc").unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::hard_link(&f, &other).unwrap();
        let msg = responder(&d).quarantine(&f).unwrap();
        assert!(msg.contains("1 other hard links"), "{msg}");
        assert_eq!(other.metadata().unwrap().mode() & 0o777, 0o755);
        held(&d);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_file_swapped_during_the_move_is_put_back() {
        let d = scratch();
        let f = d.join("payload");
        std::fs::write(&f, b"abc").unwrap();
        let dir = open_dir(&d).unwrap();
        let mut src = open_regular(&dir, OsStr::new("payload")).unwrap();
        std::fs::write(d.join("new"), b"innocent").unwrap();
        std::fs::rename(d.join("new"), &f).unwrap();
        let e = take(&dir, OsStr::new("payload"), &mut src, &d.join("staged"));
        // The original was unlinked by the swap, so its link count no longer matters.
        assert!(e.unwrap_err().to_string().contains("replaced"));
        assert_eq!(std::fs::read(&f).unwrap(), b"innocent");
        assert!(!d.join("staged").exists());
        std::fs::remove_dir_all(&d).unwrap();
    }
}
