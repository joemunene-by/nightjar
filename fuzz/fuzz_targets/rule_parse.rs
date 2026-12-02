#![no_main]

#[path = "common.rs"]
mod common;

use libfuzzer_sys::arbitrary::Unstructured;
use libfuzzer_sys::fuzz_target;
use nightjar_detect::{Engine, Rule};

const HEAD: &str = "id: fz\ntitle: t\ndescription: d\nseverity: low\ntactic: x\ntechniques: [T1]\nsummary: s\n";

fn exercise(rule: Rule, data: &[u8]) {
    let mut eng = Engine::new(vec![rule]);
    let mut u = Unstructured::new(data);
    for i in 0..4 {
        let Ok(ev) = common::event(&mut u, 1_700_000_000) else { break };
        eng.evaluate(&ev, i, &());
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else { return };
    let Ok(text) = std::str::from_utf8(rest) else { return };
    let yaml = match mode % 4 {
        0 => text.to_string(),
        1 => format!("{HEAD}when:\n{text}"),
        2 => format!("{HEAD}{text}"),
        _ => format!("{HEAD}when:\n  {text}: x\n"),
    };
    if let Ok(rule) = Rule::parse(&yaml) {
        exercise(rule, rest);
    }
});
