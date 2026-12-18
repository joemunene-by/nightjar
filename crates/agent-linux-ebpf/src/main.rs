#![no_std]
#![no_main]
#![allow(static_mut_refs)]

#[allow(dead_code)]
#[path = "../../agent-linux/src/wire.rs"]
mod wire;

use core::ffi::c_void;
use core::mem::{MaybeUninit, size_of};
use core::ptr::{addr_of, addr_of_mut, read_volatile};

use aya_ebpf::helpers::generated as h;
use aya_ebpf::macros::{kprobe, map, raw_tracepoint, tracepoint};
use aya_ebpf::maps::RingBuf;
use aya_ebpf::programs::{ProbeContext, RawTracePointContext, TracePointContext};
use wire::*;

#[map]
static EVENTS: RingBuf = RingBuf::with_byte_size(8 << 20, 0);

/// Filled in by the loader from the running kernel's BTF; read-only, so the verifier sees constants.
#[unsafe(no_mangle)]
static OFFSETS: Offsets = unsafe { core::mem::zeroed() };

macro_rules! off {
    ($f:ident) => {{
        #[allow(unused_unsafe)]
        let v = unsafe { read_volatile(addr_of!(OFFSETS.$f)) };
        v as u64
    }};
}

const S_IFMT: u32 = 0o170000;
const S_IFREG: u32 = 0o100000;
const FMODE_WRITE: u32 = 0x2;
const PTRACE_MODE_ATTACH: u64 = 0x2;
const TCP_SYN_SENT: i32 = 2;
const TCP_CLOSE: i32 = 7;
const TCP_LISTEN: i32 = 10;
const IPPROTO_TCP: u16 = 6;

#[inline(always)]
fn rd<T: Copy>(addr: u64) -> T {
    let mut v = MaybeUninit::<T>::zeroed();
    unsafe {
        h::bpf_probe_read_kernel(v.as_mut_ptr() as *mut c_void, size_of::<T>() as u32, addr as *const c_void);
        v.assume_init()
    }
}

#[inline(always)]
fn ptr(addr: u64) -> u64 {
    rd::<u64>(addr)
}

#[inline(always)]
fn current() -> u64 {
    unsafe { h::bpf_get_current_task() }
}

#[inline(always)]
fn current_tgid() -> u32 {
    (unsafe { h::bpf_get_current_pid_tgid() } >> 32) as u32
}

#[inline(always)]
fn leader_of(task: u64) -> u64 {
    let l = ptr(task + off!(task_group_leader));
    if l == 0 { task } else { l }
}

#[inline(always)]
fn tgid_of(task: u64) -> u32 {
    rd::<u32>(task + off!(task_tgid))
}

#[inline(always)]
unsafe fn fill_task(t: *mut Task, task: u64) {
    let leader = leader_of(task);
    let parent = leader_of(ptr(leader + off!(task_real_parent)));
    let cred = ptr(task + off!(task_cred));
    unsafe {
        (*t).pid = tgid_of(leader);
        (*t).start = rd::<u64>(leader + off!(task_start_boottime));
        (*t).ppid = if parent == 0 { 0 } else { tgid_of(parent) };
        (*t).pstart = if parent == 0 { 0 } else { rd::<u64>(parent + off!(task_start_boottime)) };
        (*t).uid = rd::<u32>(cred + off!(cred_uid));
        (*t).euid = rd::<u32>(cred + off!(cred_euid));
        h::bpf_probe_read_kernel(addr_of_mut!((*t).comm) as *mut c_void, 16, (leader + off!(task_comm)) as *const c_void);
    }
}

#[inline(always)]
unsafe fn header(hd: *mut Header, kind: u32, task: u64) {
    unsafe {
        (*hd).kind = kind;
        (*hd).tid = h::bpf_get_current_pid_tgid() as u32;
        (*hd).time = h::bpf_ktime_get_boot_ns();
        fill_task(addr_of_mut!((*hd).task), task);
    }
}

#[inline(always)]
unsafe fn read_str(dst: *mut u8, len: usize, src: u64) {
    unsafe {
        h::bpf_probe_read_kernel_str(dst as *mut c_void, len as u32, src as *const c_void);
    }
}

/// Walks dentry parents up to the root of the global mount tree, crossing mount points, and
/// records each component name. The reader joins them in reverse. Every iteration writes the slot
/// of its own index (empty for a mount crossing) so the verifier sees one state per iteration;
/// a running component count multiplied the states past its instruction limit.
#[inline(always)]
unsafe fn walk(out: *mut KPath, vfsmnt: u64, dentry: u64) {
    let mut vfsmnt = vfsmnt;
    let mut dentry = dentry;
    let mut mnt = vfsmnt - off!(mount_mnt);
    let mut depth = PATH_PARTS as u32;
    let mut truncated: u32 = 1;
    let parts = unsafe { addr_of_mut!((*out).parts) as *mut u8 };
    for i in 0..PATH_PARTS {
        let slot = unsafe { parts.add(i * NAME_LEN) };
        if dentry == 0 || vfsmnt == 0 {
            depth = i as u32;
            truncated = 0;
            break;
        }
        let root = ptr(vfsmnt + off!(vfsmount_root));
        let parent = ptr(dentry + off!(dentry_parent));
        if dentry == root || dentry == parent {
            let up = ptr(mnt + off!(mount_parent));
            if dentry != root || up == mnt || up == 0 {
                depth = i as u32;
                truncated = 0;
                break;
            }
            dentry = ptr(mnt + off!(mount_mountpoint));
            mnt = up;
            vfsmnt = mnt + off!(mount_mnt);
            unsafe { *slot = 0 };
            continue;
        }
        let name = ptr(dentry + off!(dentry_name) + off!(qstr_name));
        unsafe { read_str(slot, NAME_LEN, name) };
        dentry = parent;
    }
    unsafe {
        (*out).depth = depth;
        (*out).truncated = truncated;
    }
}

#[inline(always)]
unsafe fn walk_path(out: *mut KPath, path: u64) {
    unsafe { walk(out, ptr(path + off!(path_mnt)), ptr(path + off!(path_dentry))) }
}

#[inline(always)]
fn argv(args: u64) -> u32 {
    let Some(mut e) = EVENTS.reserve::<ArgvEv>(0) else { return 0 };
    let p = e.as_mut_ptr();
    unsafe {
        (*p).hdr.kind = K_ARGV;
        (*p).hdr.tid = h::bpf_get_current_pid_tgid() as u32;
        (*p).hdr.time = h::bpf_ktime_get_boot_ns();
        let slots = addr_of_mut!((*p).args) as *mut u8;
        let mut argc = 0u32;
        for i in 0..MAX_ARGS {
            let mut a: u64 = 0;
            h::bpf_probe_read_user(addr_of_mut!(a) as *mut c_void, 8, (args + (i as u64) * 8) as *const c_void);
            if a == 0 {
                break;
            }
            h::bpf_probe_read_user_str(slots.add(i * ARG_LEN) as *mut c_void, ARG_LEN as u32, a as *const c_void);
            argc += 1;
        }
        (*p).argc = argc;
    }
    e.submit(0);
    0
}

#[tracepoint(category = "syscalls", name = "sys_enter_execve")]
pub fn execve_enter(ctx: TracePointContext) -> u32 {
    argv(unsafe { ctx.read_at::<u64>(24) }.unwrap_or(0))
}

#[tracepoint(category = "syscalls", name = "sys_enter_execveat")]
pub fn execveat_enter(ctx: TracePointContext) -> u32 {
    argv(unsafe { ctx.read_at::<u64>(32) }.unwrap_or(0))
}

#[raw_tracepoint(tracepoint = "sched_process_exec")]
pub fn process_exec(ctx: RawTracePointContext) -> u32 {
    let task: u64 = ctx.arg(0);
    let old_tid: u64 = ctx.arg(1);
    let bprm: u64 = ctx.arg(2);
    let Some(mut e) = EVENTS.reserve::<ExecEv>(0) else { return 0 };
    let p = e.as_mut_ptr();
    unsafe {
        header(addr_of_mut!((*p).hdr), K_EXEC, task);
        (*p).old_tid = old_tid as u32;
        read_str(addr_of_mut!((*p).filename) as *mut u8, STR_LEN, ptr(bprm + off!(bprm_filename)));
        read_str(addr_of_mut!((*p).interp) as *mut u8, STR_LEN, ptr(bprm + off!(bprm_interp)));
        let file = ptr(bprm + off!(bprm_file));
        walk_path(addr_of_mut!((*p).exe), file + off!(file_path));
        let fs = ptr(task + off!(task_fs));
        walk_path(addr_of_mut!((*p).cwd), fs + off!(fs_pwd));
    }
    e.submit(0);
    0
}

#[raw_tracepoint(tracepoint = "sched_process_fork")]
pub fn process_fork(ctx: RawTracePointContext) -> u32 {
    let parent: u64 = ctx.arg(0);
    let child: u64 = ctx.arg(1);
    if rd::<u32>(child + off!(task_pid)) != tgid_of(child) {
        return 0;
    }
    let Some(mut e) = EVENTS.reserve::<ForkEv>(0) else { return 0 };
    let p = e.as_mut_ptr();
    unsafe {
        header(addr_of_mut!((*p).hdr), K_FORK, parent);
        fill_task(addr_of_mut!((*p).child), child);
    }
    e.submit(0);
    0
}

#[raw_tracepoint(tracepoint = "sched_process_exit")]
pub fn process_exit(ctx: RawTracePointContext) -> u32 {
    let task: u64 = ctx.arg(0);
    if rd::<u32>(task + off!(task_pid)) != tgid_of(task) {
        return 0;
    }
    let Some(mut e) = EVENTS.reserve::<ExitEv>(0) else { return 0 };
    let p = e.as_mut_ptr();
    unsafe {
        header(addr_of_mut!((*p).hdr), K_EXIT, task);
        (*p).code = rd::<u32>(task + off!(task_exit_code));
    }
    e.submit(0);
    0
}

#[inline(always)]
fn file_event(kind: u32, vfsmnt: u64, dentry: u64) -> u32 {
    let Some(mut e) = EVENTS.reserve::<FileEv>(0) else { return 0 };
    let p = e.as_mut_ptr();
    unsafe {
        header(addr_of_mut!((*p).hdr), kind, current());
        walk(addr_of_mut!((*p).path), vfsmnt, dentry);
    }
    e.submit(0);
    0
}

#[kprobe]
pub fn path_mknod(ctx: ProbeContext) -> u32 {
    let dir: u64 = ctx.arg(0).unwrap_or(0);
    let dentry: u64 = ctx.arg(1).unwrap_or(0);
    let mode: u64 = ctx.arg(2).unwrap_or(0);
    let fmt = mode as u32 & S_IFMT;
    if fmt != S_IFREG && fmt != 0 {
        return 0;
    }
    file_event(K_CREATE, ptr(dir + off!(path_mnt)), dentry)
}

#[kprobe]
pub fn path_unlink(ctx: ProbeContext) -> u32 {
    let dir: u64 = ctx.arg(0).unwrap_or(0);
    let dentry: u64 = ctx.arg(1).unwrap_or(0);
    file_event(K_UNLINK, ptr(dir + off!(path_mnt)), dentry)
}

#[kprobe]
pub fn path_rename(ctx: ProbeContext) -> u32 {
    let old_dir: u64 = ctx.arg(0).unwrap_or(0);
    let old_dentry: u64 = ctx.arg(1).unwrap_or(0);
    let new_dir: u64 = ctx.arg(2).unwrap_or(0);
    let new_dentry: u64 = ctx.arg(3).unwrap_or(0);
    let Some(mut e) = EVENTS.reserve::<RenameEv>(0) else { return 0 };
    let p = e.as_mut_ptr();
    unsafe {
        header(addr_of_mut!((*p).hdr), K_RENAME, current());
        walk(addr_of_mut!((*p).from), ptr(old_dir + off!(path_mnt)), old_dentry);
        walk(addr_of_mut!((*p).to), ptr(new_dir + off!(path_mnt)), new_dentry);
    }
    e.submit(0);
    0
}

/// Attached to the function that releases a process's reference to an open file, so a file
/// opened for writing reports once when the writer is done with it.
#[kprobe]
pub fn write_close(ctx: ProbeContext) -> u32 {
    let file: u64 = ctx.arg(0).unwrap_or(0);
    if file == 0 || rd::<u32>(file + off!(file_mode)) & FMODE_WRITE == 0 {
        return 0;
    }
    let inode = ptr(file + off!(file_inode));
    if rd::<u16>(inode + off!(inode_mode)) as u32 & S_IFMT != S_IFREG {
        return 0;
    }
    let path = file + off!(file_path);
    file_event(K_WRITE, ptr(path + off!(path_mnt)), ptr(path + off!(path_dentry)))
}

#[raw_tracepoint(tracepoint = "signal_generate")]
pub fn signal_generate(ctx: RawTracePointContext) -> u32 {
    let sig = ctx.arg::<u64>(0) as i32;
    let info: u64 = ctx.arg(1);
    let target: u64 = ctx.arg(2);
    if sig == 0 || target == 0 {
        return 0;
    }
    // SEND_SIG_NOINFO (0) is a plain kill(2) from user space; SEND_SIG_PRIV (1) is the kernel.
    let code = match info {
        0 => 0,
        1 => return 0,
        i => rd::<i32>(i + off!(siginfo_code)),
    };
    if code > 0 || tgid_of(target) == current_tgid() {
        return 0;
    }
    let Some(mut e) = EVENTS.reserve::<SignalEv>(0) else { return 0 };
    let p = e.as_mut_ptr();
    unsafe {
        header(addr_of_mut!((*p).hdr), K_SIGNAL, current());
        fill_task(addr_of_mut!((*p).target), target);
        (*p).sig = sig;
        (*p).code = code;
    }
    e.submit(0);
    0
}

#[kprobe]
pub fn ptrace_check(ctx: ProbeContext) -> u32 {
    let child: u64 = ctx.arg(0).unwrap_or(0);
    let mode: u64 = ctx.arg(1).unwrap_or(0);
    if mode & PTRACE_MODE_ATTACH == 0 || child == 0 || tgid_of(child) == current_tgid() {
        return 0;
    }
    let Some(mut e) = EVENTS.reserve::<AccessEv>(0) else { return 0 };
    let p = e.as_mut_ptr();
    unsafe {
        header(addr_of_mut!((*p).hdr), K_ACCESS, current());
        fill_task(addr_of_mut!((*p).target), child);
        (*p).mode = mode as u32;
    }
    e.submit(0);
    0
}

#[raw_tracepoint(tracepoint = "module_load")]
pub fn module_load(ctx: RawTracePointContext) -> u32 {
    let module: u64 = ctx.arg(0);
    let Some(mut e) = EVENTS.reserve::<ModuleEv>(0) else { return 0 };
    let p = e.as_mut_ptr();
    unsafe {
        header(addr_of_mut!((*p).hdr), K_MODULE, current());
        read_str(addr_of_mut!((*p).name) as *mut u8, NAME_LEN, module + off!(module_name));
    }
    e.submit(0);
    0
}

/// Field offsets in the stable sock:inet_sock_set_state record (include/trace/events/sock.h).
#[tracepoint(category = "sock", name = "inet_sock_set_state")]
pub fn sock_state(ctx: TracePointContext) -> u32 {
    let (old, new, proto) =
        unsafe { (ctx.read_at::<i32>(16).unwrap_or(0), ctx.read_at::<i32>(20).unwrap_or(0), ctx.read_at::<u16>(30).unwrap_or(0)) };
    if proto != IPPROTO_TCP {
        return 0;
    }
    let dir = if old == TCP_CLOSE && new == TCP_SYN_SENT {
        NET_CONNECT
    } else if new == TCP_LISTEN {
        NET_LISTEN
    } else {
        return 0;
    };
    let Some(mut e) = EVENTS.reserve::<NetEv>(0) else { return 0 };
    let p = e.as_mut_ptr();
    unsafe {
        header(addr_of_mut!((*p).hdr), K_NET, current());
        (*p).dir = dir;
        (*p).sport = ctx.read_at::<u16>(24).unwrap_or(0);
        (*p).dport = ctx.read_at::<u16>(26).unwrap_or(0);
        let family = ctx.read_at::<u16>(28).unwrap_or(0);
        (*p).family = family;
        if family == 10 {
            (*p).saddr = ctx.read_at::<[u8; 16]>(40).unwrap_or([0; 16]);
            (*p).daddr = ctx.read_at::<[u8; 16]>(56).unwrap_or([0; 16]);
        } else {
            let mut s = [0u8; 16];
            let mut d = [0u8; 16];
            let a = ctx.read_at::<[u8; 4]>(32).unwrap_or([0; 4]);
            let b = ctx.read_at::<[u8; 4]>(36).unwrap_or([0; 4]);
            s[..4].copy_from_slice(&a);
            d[..4].copy_from_slice(&b);
            (*p).saddr = s;
            (*p).daddr = d;
        }
    }
    e.submit(0);
    0
}

#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";

#[cfg(not(test))]
#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}
