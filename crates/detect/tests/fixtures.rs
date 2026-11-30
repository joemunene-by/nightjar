use std::path::PathBuf;
use std::process::Command;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn run(args: &[&str]) -> (bool, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_nightjar-rules")).args(args).current_dir(root()).output().expect("nightjar-rules runs");
    (out.status.success(), format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr)))
}

#[test]
fn every_fixture_case_passes() {
    let (ok, out) = run(&["test", "rules", "fixtures/rules"]);
    let failures: Vec<&str> = out.lines().filter(|l| l.starts_with("FAIL")).collect();
    assert!(ok, "{}\n{}", failures.join("\n"), out.lines().last().unwrap_or(""));
}

#[test]
fn rule_pack_lints_clean_and_every_rule_has_a_fixture() {
    let (ok, out) = run(&["lint", "rules", "--fixtures", "fixtures/rules"]);
    let errors: Vec<&str> = out.lines().filter(|l| l.starts_with("error")).collect();
    assert!(ok, "{}", errors.join("\n"));
}
