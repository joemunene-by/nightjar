#![no_main]

#[path = "common.rs"]
mod common;

use libfuzzer_sys::arbitrary::{Result, Unstructured};
use libfuzzer_sys::fuzz_target;
use nightjar_detect::{Ctx, ProcInfo, render};

fn run(u: &mut Unstructured) -> Result<()> {
    let template: String = u.arbitrary()?;
    let ev = common::event(u, 1_700_000_000)?;
    let p = ProcInfo::from_process(&common::process(u, 4)?, (0..u.int_in_range(0..=4usize)?).map(|_| common::text(u)).collect::<Result<_>>()?);
    let ctx = Ctx { ev: &ev, subject: p.clone(), actor: p.clone(), parent: Some(p.clone()), ancestors: vec![p.clone(), p] };
    let out = render(&template, &ctx);
    let opens = template.matches('{').count();
    assert!(out.chars().count() <= template.chars().count() + 240 * opens);
    if opens == 0 {
        assert_eq!(out, template);
    }
    Ok(())
}

fuzz_target!(|data: &[u8]| {
    let _ = run(&mut Unstructured::new(data));
});
