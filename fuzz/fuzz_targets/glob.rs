#![no_main]

use libfuzzer_sys::fuzz_target;
use nightjar_detect::rule::glob_regex;

fuzz_target!(|g: &str| {
    let re = glob_regex(g);
    if g.len() < 4096 {
        let re = re.unwrap_or_else(|e| panic!("glob {g:?} did not compile: {e}"));
        if !g.contains(['*', '?']) {
            assert!(re.is_match(g), "glob {g:?} does not match itself");
        }
    }
});
