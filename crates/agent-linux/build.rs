use std::path::PathBuf;

/// Embeds the compiled BPF object when it exists, so the agent ships as one file. Without it the
/// binary still builds (and tests run on any OS); `--bpf` then names the object at run time.
fn main() {
    println!("cargo::rustc-check-cfg=cfg(embedded_bpf)");
    println!("cargo::rerun-if-env-changed=NIGHTJAR_BPF_OBJ");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("linux") {
        return;
    }
    let manifest = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let obj = std::env::var_os("NIGHTJAR_BPF_OBJ")
        .map(PathBuf::from)
        .unwrap_or_else(|| manifest.join("../agent-linux-ebpf/target/bpfel-unknown-none/release/nightjar-ebpf"));
    println!("cargo::rerun-if-changed={}", obj.display());
    if obj.is_file() {
        let out = PathBuf::from(std::env::var("OUT_DIR").unwrap()).join("nightjar.bpf.o");
        std::fs::copy(&obj, &out).expect("copying BPF object");
        println!("cargo::rustc-cfg=embedded_bpf");
    }
}
