//! The CLI's `--trusted-keys` option, driven against the bundled valid
//! vector: the verdict must say whether the issuer was checked, and a
//! pack under keys the caller does not trust must fail.

use std::io::Write;
use std::process::{Command, Output};

const VALID_VECTOR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/vectors/valid.jsonl");

/// The keys the vector declares, written out as a trusted-keys file.
fn vector_keys_file() -> tempfile::NamedTempFile {
    let pack = std::fs::read_to_string(VALID_VECTOR).expect("read vector");
    let keys = pack
        .lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .find(|record| record["record"] == "signing_keys")
        .expect("vector has a signing_keys record");
    let mut file = tempfile::NamedTempFile::new().expect("temp file");
    file.write_all(
        serde_json::json!({ "keys": keys["keys"] })
            .to_string()
            .as_bytes(),
    )
    .expect("write keys");
    file
}

fn run(extra_args: &[&std::ffi::OsStr]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_scrutari-verify"))
        .arg("--pack")
        .arg(VALID_VECTOR)
        .args(extra_args)
        .output()
        .expect("run scrutari-verify")
}

#[test]
fn without_trusted_keys_the_verdict_says_issuer_not_checked() {
    let output = run(&[]);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(output.status.code(), Some(0), "stdout: {stdout}");
    assert!(stdout.contains("RESULT: PASS"), "stdout: {stdout}");
    assert!(stdout.contains("issuer not checked"), "stdout: {stdout}");
    assert!(
        stdout.contains("NOTE: Issuer not checked"),
        "stdout: {stdout}"
    );
    assert!(!stdout.contains("complete"), "stdout: {stdout}");
}

#[test]
fn with_the_issuers_keys_the_verdict_says_signed_by_trusted_keys() {
    let keys = vector_keys_file();
    let output = run(&["--trusted-keys".as_ref(), keys.path().as_os_str()]);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(output.status.code(), Some(0), "stdout: {stdout}");
    assert!(stdout.contains("[PASS] key_trust"), "stdout: {stdout}");
    assert!(
        stdout.contains("signed by keys you trust"),
        "stdout: {stdout}"
    );
    assert!(!stdout.contains("Issuer not checked"), "stdout: {stdout}");
}

#[test]
fn with_other_keys_the_pack_fails() {
    let mut keys = tempfile::NamedTempFile::new().expect("temp file");
    keys.write_all(br#"{"keys":[{"key_id":"someone-else","public_key_hex":"00ff"}]}"#)
        .expect("write keys");
    let output = run(&["--trusted-keys".as_ref(), keys.path().as_os_str()]);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(output.status.code(), Some(1), "stdout: {stdout}");
    assert!(stdout.contains("[FAIL] key_trust"), "stdout: {stdout}");
    assert!(stdout.contains("RESULT: FAIL"), "stdout: {stdout}");
}

#[test]
fn json_output_reports_issuer_checked_and_notes() {
    let unchecked = run(&["--json".as_ref()]);
    let report: serde_json::Value = serde_json::from_slice(&unchecked.stdout).expect("json report");
    assert_eq!(report["passed"], true);
    assert_eq!(report["issuer_checked"], false);
    assert!(!report["notes"].as_array().expect("notes").is_empty());

    let keys = vector_keys_file();
    let checked = run(&[
        "--json".as_ref(),
        "--trusted-keys".as_ref(),
        keys.path().as_os_str(),
    ]);
    let report: serde_json::Value = serde_json::from_slice(&checked.stdout).expect("json report");
    assert_eq!(report["passed"], true);
    assert_eq!(report["issuer_checked"], true);
}

#[test]
fn an_unreadable_trusted_keys_file_is_an_error_not_a_pass() {
    let mut keys = tempfile::NamedTempFile::new().expect("temp file");
    keys.write_all(br#"{"keys":[]}"#).expect("write keys");
    let output = run(&["--trusted-keys".as_ref(), keys.path().as_os_str()]);
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
}
