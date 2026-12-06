//! Cancellation is covered by unit tests (agent, interactive loop, shell tool, cancel module).
//! Real Ctrl+C delivery is not exercised here because signalling a child process and timing a
//! slow loopback response is not deterministic across platforms; it is verified manually.
//! This file only pins what is observable without a signal: `athena exec` exposes no cancel input.

use std::process::Command;

#[test]
fn exec_help_exposes_no_cancel_option() {
    let out = Command::new(env!("CARGO_BIN_EXE_athena"))
        .args(["exec", "--help"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let help = String::from_utf8_lossy(&out.stdout).to_lowercase();
    assert!(!help.contains("cancel"), "{help}");
}
