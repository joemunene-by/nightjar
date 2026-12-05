#![no_main]

use libfuzzer_sys::fuzz_target;
use nightjar_proto::{Action, Batch, Event, IngestReply};
use serde::Serialize;
use serde::de::DeserializeOwned;

fn round_trip<T: DeserializeOwned + Serialize + PartialEq + std::fmt::Debug>(data: &[u8]) {
    if let Ok(v) = serde_json::from_slice::<T>(data) {
        let wire = serde_json::to_vec(&v).unwrap();
        let back: T = serde_json::from_slice(&wire).unwrap_or_else(|e| panic!("re-reading {} failed: {e}", String::from_utf8_lossy(&wire)));
        assert_eq!(back, v);
    }
}

fuzz_target!(|data: &[u8]| {
    round_trip::<Event>(data);
    round_trip::<Batch>(data);
    round_trip::<Action>(data);
    round_trip::<IngestReply>(data);
});
