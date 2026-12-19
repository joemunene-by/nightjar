//! Just enough of a BTF reader to find struct member offsets in /sys/kernel/btf/vmlinux.

use std::collections::HashMap;

use anyhow::{Context, Result, anyhow, bail};

use crate::wire::Offsets;

const MAGIC: u16 = 0xeb9f;

const KIND_INT: u32 = 1;
const KIND_ARRAY: u32 = 3;
const KIND_STRUCT: u32 = 4;
const KIND_UNION: u32 = 5;
const KIND_ENUM: u32 = 6;
const KIND_FUNC_PROTO: u32 = 13;
const KIND_VAR: u32 = 14;
const KIND_DATASEC: u32 = 15;
const KIND_DECL_TAG: u32 = 17;
const KIND_ENUM64: u32 = 19;

struct Member {
    name: u32,
    ty: u32,
    bit_offset: u32,
}

struct Type {
    name: u32,
    kind: u32,
    /// The referenced type for typedef, const, volatile, restrict, pointer and type tag.
    ty: u32,
    members: Vec<Member>,
}

pub struct Btf {
    types: Vec<Type>,
    strings: Vec<u8>,
    by_name: HashMap<String, Vec<usize>>,
}

fn u16_at(b: &[u8], at: usize) -> Result<u16> {
    Ok(u16::from_le_bytes(b.get(at..at + 2).ok_or_else(|| anyhow!("btf truncated"))?.try_into()?))
}

fn u32_at(b: &[u8], at: usize) -> Result<u32> {
    Ok(u32::from_le_bytes(b.get(at..at + 4).ok_or_else(|| anyhow!("btf truncated"))?.try_into()?))
}

impl Btf {
    pub fn parse(b: &[u8]) -> Result<Self> {
        if u16_at(b, 0)? != MAGIC {
            bail!("not little-endian BTF");
        }
        let hdr_len = u32_at(b, 4)? as usize;
        let type_off = hdr_len + u32_at(b, 8)? as usize;
        let type_len = u32_at(b, 12)? as usize;
        let str_off = hdr_len + u32_at(b, 16)? as usize;
        let str_len = u32_at(b, 20)? as usize;
        let strings = b.get(str_off..str_off + str_len).context("btf string section out of range")?.to_vec();
        let tb = b.get(type_off..type_off + type_len).context("btf type section out of range")?;

        // Type ids start at 1; slot 0 is the implicit void type.
        let mut types = vec![Type { name: 0, kind: 0, ty: 0, members: vec![] }];
        let mut at = 0;
        while at < tb.len() {
            let name = u32_at(tb, at)?;
            let info = u32_at(tb, at + 4)?;
            let ty = u32_at(tb, at + 8)?;
            at += 12;
            let vlen = (info & 0xffff) as usize;
            let kind = (info >> 24) & 0x1f;
            let kflag = info >> 31 == 1;
            let mut members = Vec::new();
            match kind {
                KIND_INT | KIND_VAR | KIND_DECL_TAG => at += 4,
                KIND_ARRAY => at += 12,
                KIND_STRUCT | KIND_UNION => {
                    for _ in 0..vlen {
                        let off = u32_at(tb, at + 8)?;
                        members.push(Member {
                            name: u32_at(tb, at)?,
                            ty: u32_at(tb, at + 4)?,
                            bit_offset: if kflag { off & 0xff_ffff } else { off },
                        });
                        at += 12;
                    }
                }
                KIND_ENUM | KIND_FUNC_PROTO => at += 8 * vlen,
                KIND_DATASEC | KIND_ENUM64 => at += 12 * vlen,
                _ => {}
            }
            types.push(Type { name, kind, ty, members });
        }

        let mut btf = Btf { types, strings, by_name: HashMap::new() };
        for i in 1..btf.types.len() {
            if matches!(btf.types[i].kind, KIND_STRUCT | KIND_UNION) && btf.types[i].name != 0 {
                let n = btf.name(btf.types[i].name).to_string();
                btf.by_name.entry(n).or_default().push(i);
            }
        }
        Ok(btf)
    }

    fn name(&self, off: u32) -> &str {
        let s = self.strings.get(off as usize..).unwrap_or_default();
        let end = s.iter().position(|&c| c == 0).unwrap_or(s.len());
        std::str::from_utf8(&s[..end]).unwrap_or("")
    }

    /// Follows typedefs, const and volatile down to the struct or union a member names.
    fn resolve(&self, mut id: u32) -> Option<usize> {
        for _ in 0..16 {
            let t = self.types.get(id as usize)?;
            match t.kind {
                KIND_STRUCT | KIND_UNION => return Some(id as usize),
                8..=11 | 18 => {}
                _ => return None,
            }
            id = t.ty;
        }
        None
    }

    /// Byte offset of `member` in `strukt`, searching anonymous unions and structs too.
    pub fn offset(&self, strukt: &str, member: &str) -> Result<u32> {
        let ids = self.by_name.get(strukt).ok_or_else(|| anyhow!("struct {strukt} not in BTF"))?;
        for &id in ids {
            if let Some(bits) = self.find(id, member, 0) {
                if bits % 8 != 0 {
                    bail!("{strukt}.{member} is a bitfield");
                }
                return Ok(bits / 8);
            }
        }
        bail!("{strukt}.{member} not in BTF")
    }

    fn find(&self, id: usize, member: &str, base: u32) -> Option<u32> {
        for m in &self.types[id].members {
            if m.name == 0 {
                if let Some(inner) = self.resolve(m.ty)
                    && let Some(o) = self.find(inner, member, base + m.bit_offset)
                {
                    return Some(o);
                }
            } else if self.name(m.name) == member {
                return Some(base + m.bit_offset);
            }
        }
        None
    }

    pub fn offsets(&self) -> Result<Offsets> {
        Ok(Offsets {
            task_pid: self.offset("task_struct", "pid")?,
            task_tgid: self.offset("task_struct", "tgid")?,
            task_real_parent: self.offset("task_struct", "real_parent")?,
            task_group_leader: self.offset("task_struct", "group_leader")?,
            task_start_boottime: self.offset("task_struct", "start_boottime")?,
            task_cred: self.offset("task_struct", "cred")?,
            task_fs: self.offset("task_struct", "fs")?,
            task_exit_code: self.offset("task_struct", "exit_code")?,
            task_comm: self.offset("task_struct", "comm")?,
            task_mm: self.offset("task_struct", "mm")?,
            mm_arg_start: self.offset("mm_struct", "arg_start")?,
            mm_arg_end: self.offset("mm_struct", "arg_end")?,
            cred_uid: self.offset("cred", "uid")?,
            cred_euid: self.offset("cred", "euid")?,
            fs_pwd: self.offset("fs_struct", "pwd")?,
            path_mnt: self.offset("path", "mnt")?,
            path_dentry: self.offset("path", "dentry")?,
            dentry_parent: self.offset("dentry", "d_parent")?,
            dentry_name: self.offset("dentry", "d_name")?,
            qstr_name: self.offset("qstr", "name")?,
            vfsmount_root: self.offset("vfsmount", "mnt_root")?,
            mount_mnt: self.offset("mount", "mnt")?,
            mount_parent: self.offset("mount", "mnt_parent")?,
            mount_mountpoint: self.offset("mount", "mnt_mountpoint")?,
            file_path: self.offset("file", "f_path")?,
            file_mode: self.offset("file", "f_mode")?,
            file_inode: self.offset("file", "f_inode")?,
            inode_mode: self.offset("inode", "i_mode")?,
            bprm_file: self.offset("linux_binprm", "file")?,
            bprm_filename: self.offset("linux_binprm", "filename")?,
            bprm_interp: self.offset("linux_binprm", "interp")?,
            bprm_argc: self.offset("linux_binprm", "argc")?,
            module_name: self.offset("module", "name")?,
            siginfo_code: self.offset("kernel_siginfo", "si_code")?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Builder {
        types: Vec<u8>,
        strings: Vec<u8>,
        next_id: u32,
    }

    impl Builder {
        fn new() -> Self {
            Self { types: vec![], strings: vec![0], next_id: 1 }
        }
        fn s(&mut self, name: &str) -> u32 {
            if name.is_empty() {
                return 0;
            }
            let off = self.strings.len() as u32;
            self.strings.extend_from_slice(name.as_bytes());
            self.strings.push(0);
            off
        }
        fn head(&mut self, name: &str, kind: u32, vlen: u32, kflag: bool, size_or_type: u32) -> u32 {
            let n = self.s(name);
            let info = (kind << 24) | vlen | if kflag { 1 << 31 } else { 0 };
            for w in [n, info, size_or_type] {
                self.types.extend_from_slice(&w.to_le_bytes());
            }
            self.next_id += 1;
            self.next_id - 1
        }
        fn int(&mut self, name: &str) -> u32 {
            let id = self.head(name, KIND_INT, 0, false, 4);
            self.types.extend_from_slice(&32u32.to_le_bytes());
            id
        }
        fn strukt(&mut self, name: &str, kind: u32, kflag: bool, members: &[(&str, u32, u32)]) -> u32 {
            let id = self.head(name, kind, members.len() as u32, kflag, 64);
            for (m, ty, off) in members {
                let n = self.s(m);
                for w in [n, *ty, *off] {
                    self.types.extend_from_slice(&w.to_le_bytes());
                }
            }
            id
        }
        fn finish(self) -> Vec<u8> {
            let mut b = Vec::new();
            b.extend_from_slice(&MAGIC.to_le_bytes());
            b.push(1);
            b.push(0);
            for w in [24u32, 0, self.types.len() as u32, self.types.len() as u32, self.strings.len() as u32] {
                b.extend_from_slice(&w.to_le_bytes());
            }
            b.extend_from_slice(&self.types);
            b.extend_from_slice(&self.strings);
            b
        }
    }

    #[test]
    fn finds_members_through_anonymous_unions_and_typedefs() {
        let mut b = Builder::new();
        let int = b.int("int");
        let ptr = b.head("", 2, 0, false, int);
        let hash = b.strukt("", KIND_UNION, false, &[("hash_len", int, 0)]);
        b.strukt("qstr", KIND_STRUCT, false, &[("", hash, 0), ("name", ptr, 64)]);
        let inner = b.strukt("", KIND_STRUCT, false, &[("si_signo", int, 0), ("si_errno", int, 32), ("si_code", int, 64)]);
        let td = b.head("", 8, 0, false, inner);
        b.strukt("kernel_siginfo", KIND_STRUCT, false, &[("", td, 0)]);
        b.strukt("flags", KIND_STRUCT, true, &[("a", int, (3 << 24) | 5), ("b", int, 64)]);
        let btf = Btf::parse(&b.finish()).unwrap();
        assert_eq!(btf.offset("qstr", "name").unwrap(), 8);
        assert_eq!(btf.offset("qstr", "hash_len").unwrap(), 0);
        assert_eq!(btf.offset("kernel_siginfo", "si_code").unwrap(), 8);
        assert_eq!(btf.offset("flags", "b").unwrap(), 8, "kind_flag offsets drop the bitfield size");
        assert!(btf.offset("flags", "a").is_err(), "bitfields cannot be read by byte offset");
        assert!(btf.offset("qstr", "nope").is_err());
        assert!(btf.offset("nope", "name").is_err());
    }

    #[test]
    fn rejects_foreign_data() {
        assert!(Btf::parse(b"\x7fELF0000000000000000000000").is_err());
        assert!(Btf::parse(&[0x9f, 0xeb, 1]).is_err());
    }
}
