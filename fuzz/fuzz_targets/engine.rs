#![no_main]

#[path = "common.rs"]
mod common;

use std::cell::Cell;

use libfuzzer_sys::arbitrary::Unstructured;
use libfuzzer_sys::fuzz_target;
use nightjar_detect::{Lineage, ProcInfo};
use nightjar_proto::{ProcKey, Process, Signing};

struct Loopy<'a> {
    seed: &'a [u8],
    calls: Cell<usize>,
}

impl Lineage for Loopy<'_> {
    fn lookup(&self, _: &str, key: &str) -> Option<ProcInfo> {
        let n = self.calls.get();
        self.calls.set(n + 1);
        let b = *self.seed.get(n % self.seed.len().max(1))?;
        if b % 5 == 0 {
            return None;
        }
        let parent = match b % 3 {
            0 => key.to_string(),
            1 => format!("{}.{}", b % 7, b % 2),
            _ => format!("{key}x"),
        };
        let p = Process {
            key: ProcKey(key.to_string()),
            pid: 1,
            ppid: 1,
            parent: Some(ProcKey(parent)),
            responsible: None,
            path: format!("/bin/{b}"),
            uid: 0,
            euid: 0,
            start_time: None,
            tty: None,
            signing: Signing::default(),
        };
        Some(ProcInfo::from_process(&p, vec!["curl x | sh".into()]))
    }
}

fuzz_target!(|data: &[u8]| {
    let mut eng = common::engine();
    let lineage = Loopy { seed: data.get(..16).unwrap_or(data), calls: Cell::new(0) };
    let mut u = Unstructured::new(data);
    for i in 0..256 {
        let Ok(ev) = common::event(&mut u, 1_700_000_000 + i) else { break };
        lineage.calls.set(0);
        eng.evaluate(&ev, i, &lineage);
        assert!(lineage.calls.get() <= 40, "{} lineage lookups for one event", lineage.calls.get());
    }
});
