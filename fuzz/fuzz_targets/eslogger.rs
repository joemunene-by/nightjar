#![no_main]

#[allow(dead_code)]
#[path = "../../crates/agent/src/macos.rs"]
mod macos;

use libfuzzer_sys::fuzz_target;
use nightjar_proto::Event;

fuzz_target!(|line: &str| {
    if let Ok(Some(ev)) = macos::parse_line(line, "h", 1) {
        let wire = serde_json::to_string(&ev).unwrap();
        let back: Event = serde_json::from_str(&wire).unwrap_or_else(|e| panic!("agent output does not parse on the server: {e}: {wire}"));
        assert_eq!(back, ev);
    }
});
