//! The record kept beside each quarantined file, shared by the macOS and Linux agents.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use serde_json::Value;

#[derive(Debug)]
pub struct Record {
    pub resolved: PathBuf,
    pub uid: u32,
    pub gid: u32,
    pub mode: u32,
    entries: Vec<Value>,
    index: usize,
}

pub fn valid_digest(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Finds the latest record of the file with `sha256` being quarantined from `original`.
pub fn find(qdir: &Path, sha256: &str, original: &str) -> Result<Record> {
    ensure!(valid_digest(sha256), "not a SHA-256 digest");
    let bytes = std::fs::read(qdir.join(format!("{sha256}.json"))).context("no file with that digest is in quarantine")?;
    let entries: Vec<Value> = serde_json::from_slice(&bytes).context("the quarantine record is unreadable")?;
    let index = entries
        .iter()
        .rposition(|e| e["original_path"].as_str() == Some(original))
        .with_context(|| format!("that file was not quarantined from {original}"))?;
    let e = &entries[index];
    let id = |k: &str| e[k].as_u64().and_then(|v| u32::try_from(v).ok()).with_context(|| format!("the quarantine record has no {k}"));
    let (uid, gid) = (id("uid")?, id("gid")?);
    let mode = e["mode"]
        .as_str()
        .and_then(|m| u32::from_str_radix(m, 8).ok())
        .filter(|m| *m <= 0o7777)
        .context("the quarantine record has no mode")?;
    let resolved = PathBuf::from(e["resolved_path"].as_str().context("the quarantine record has no path")?);
    Ok(Record { resolved, uid, gid, mode, entries, index })
}

/// Drops the restored record, and the held file along with the last one.
pub fn forget(qdir: &Path, sha256: &str, mut r: Record) -> Result<()> {
    r.entries.remove(r.index);
    let sidecar = qdir.join(format!("{sha256}.json"));
    if r.entries.is_empty() {
        std::fs::remove_file(qdir.join(sha256))?;
        std::fs::remove_file(sidecar)?;
    } else {
        std::fs::write(sidecar, serde_json::to_vec_pretty(&r.entries)?)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const D: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    fn qdir(entries: Value) -> PathBuf {
        let d = std::env::temp_dir().join(format!("nj-held-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join(D), b"abc").unwrap();
        std::fs::write(d.join(format!("{D}.json")), entries.to_string()).unwrap();
        d
    }

    fn entry(path: &str, mode: &str) -> Value {
        serde_json::json!({ "original_path": path, "resolved_path": path, "uid": 501, "gid": 20, "mode": mode })
    }

    #[test]
    fn finds_the_latest_matching_record_and_forgets_only_it() {
        let q = qdir(serde_json::json!([entry("/tmp/a", "755"), entry("/tmp/b", "644"), entry("/tmp/a", "4750")]));
        let r = find(&q, D, "/tmp/a").unwrap();
        assert_eq!((r.uid, r.gid, r.mode), (501, 20, 0o4750));
        forget(&q, D, r).unwrap();
        assert!(q.join(D).exists(), "two records still need the held file");
        assert_eq!(find(&q, D, "/tmp/a").unwrap().mode, 0o755);

        forget(&q, D, find(&q, D, "/tmp/a").unwrap()).unwrap();
        forget(&q, D, find(&q, D, "/tmp/b").unwrap()).unwrap();
        assert_eq!(std::fs::read_dir(&q).unwrap().count(), 0, "the last restore removes the file and its record");
        std::fs::remove_dir_all(&q).unwrap();
    }

    #[test]
    fn refuses_bad_digests_unknown_paths_and_bad_records() {
        let q = qdir(serde_json::json!([entry("/tmp/a", "755"), entry("/tmp/c", "99999")]));
        for bad in ["", "../etc/passwd", &D.to_uppercase(), &D[1..]] {
            assert!(find(&q, bad, "/tmp/a").is_err(), "{bad}");
        }
        assert!(find(&q, D, "/tmp/other").unwrap_err().to_string().contains("not quarantined from"));
        assert!(find(&q, D, "/tmp/c").unwrap_err().to_string().contains("mode"));
        std::fs::remove_dir_all(&q).unwrap();
    }
}
