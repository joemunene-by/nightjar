//! Records the BPF programs write into the ring buffer. Shared verbatim with the eBPF crate, so it
//! must stay `no_std` and `repr(C)`.

pub const NAME_LEN: usize = 64;
pub const PATH_PARTS: usize = 24;
pub const STR_LEN: usize = 256;
pub const ARG_CHUNK: usize = 1024;
pub const ARG_CHUNKS: usize = 8;

pub const K_EXEC: u32 = 1;
pub const K_FORK: u32 = 3;
pub const K_EXIT: u32 = 4;
pub const K_CREATE: u32 = 5;
pub const K_WRITE: u32 = 6;
pub const K_RENAME: u32 = 7;
pub const K_UNLINK: u32 = 8;
pub const K_SIGNAL: u32 = 9;
pub const K_ACCESS: u32 = 10;
pub const K_MODULE: u32 = 11;
pub const K_NET: u32 = 12;

pub const NET_CONNECT: u16 = 1;
pub const NET_LISTEN: u16 = 2;

/// The thread group a record is about, identified by its leader.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Task {
    pub pid: u32,
    pub ppid: u32,
    /// `task_struct.start_boottime` of the group leader, in ns since boot.
    pub start: u64,
    pub pstart: u64,
    pub uid: u32,
    pub euid: u32,
    pub comm: [u8; 16],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Header {
    pub kind: u32,
    pub tid: u32,
    /// ns since boot, from `bpf_ktime_get_boot_ns`.
    pub time: u64,
    pub task: Task,
}

/// A path as dentry names from the leaf upwards; the reader reverses and joins them.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct KPath {
    pub depth: u32,
    pub truncated: u32,
    pub parts: [[u8; NAME_LEN]; PATH_PARTS],
}

#[repr(C)]
pub struct ExecEv {
    pub hdr: Header,
    /// Bytes of `args` that were read. The arguments are separated by NULs.
    pub args_len: u32,
    pub argc: u32,
    pub filename: [u8; STR_LEN],
    pub interp: [u8; STR_LEN],
    pub exe: KPath,
    pub cwd: KPath,
    pub args: [u8; ARG_CHUNK * ARG_CHUNKS],
}

#[repr(C)]
pub struct ForkEv {
    pub hdr: Header,
    pub child: Task,
}

#[repr(C)]
pub struct ExitEv {
    pub hdr: Header,
    /// Raw wait status: exit code in bits 8-15, terminating signal in bits 0-6.
    pub code: u32,
    pub _pad: u32,
}

#[repr(C)]
pub struct FileEv {
    pub hdr: Header,
    pub path: KPath,
}

#[repr(C)]
pub struct RenameEv {
    pub hdr: Header,
    pub from: KPath,
    pub to: KPath,
}

#[repr(C)]
pub struct SignalEv {
    pub hdr: Header,
    pub target: Task,
    pub sig: i32,
    pub code: i32,
}

#[repr(C)]
pub struct AccessEv {
    pub hdr: Header,
    pub target: Task,
    pub mode: u32,
    pub _pad: u32,
}

#[repr(C)]
pub struct ModuleEv {
    pub hdr: Header,
    pub name: [u8; NAME_LEN],
}

#[repr(C)]
pub struct NetEv {
    pub hdr: Header,
    pub family: u16,
    pub dir: u16,
    pub sport: u16,
    pub dport: u16,
    pub saddr: [u8; 16],
    pub daddr: [u8; 16],
}

/// Kernel struct member offsets, read from the running kernel's BTF at load time and handed to
/// the BPF programs as a read-only global. This keeps one object working across kernel builds
/// without CO-RE support in the Rust BPF toolchain.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Offsets {
    pub task_pid: u32,
    pub task_tgid: u32,
    pub task_real_parent: u32,
    pub task_group_leader: u32,
    pub task_start_boottime: u32,
    pub task_cred: u32,
    pub task_fs: u32,
    pub task_exit_code: u32,
    pub task_comm: u32,
    pub task_mm: u32,
    pub mm_arg_start: u32,
    pub mm_arg_end: u32,
    pub cred_uid: u32,
    pub cred_euid: u32,
    pub fs_pwd: u32,
    pub path_mnt: u32,
    pub path_dentry: u32,
    pub dentry_parent: u32,
    pub dentry_name: u32,
    pub qstr_name: u32,
    pub vfsmount_root: u32,
    pub mount_mnt: u32,
    pub mount_parent: u32,
    pub mount_mountpoint: u32,
    pub file_path: u32,
    pub file_mode: u32,
    pub file_inode: u32,
    pub inode_mode: u32,
    pub bprm_file: u32,
    pub bprm_filename: u32,
    pub bprm_interp: u32,
    pub bprm_argc: u32,
    pub module_name: u32,
    pub siginfo_code: u32,
}
