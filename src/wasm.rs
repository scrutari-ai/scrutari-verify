//! Browser entry point: the same verification engine, compiled to
//! wasm32 with the pure-Rust backend (`--features wasm`), so a pack
//! can be checked entirely client-side. Nothing is uploaded anywhere;
//! the page hands the JSONL text in, a JSON report comes back.

use wasm_bindgen::prelude::wasm_bindgen;

use crate::chain::{is_chain_pack, verify_chain, verify_chain_trusted};
use crate::legacy_export::{LEGACY_EXPORT_NOTICE, LEGACY_EXPORT_PROFILE, is_legacy_export};
use crate::verify::{Report, TrustedKeys, verify, verify_trusted};

/// Verify a pack (Merkle v2 or chain/v1, auto-detected) under the public
/// keys it declares, and return the report as JSON:
/// `{"passed": bool, "issuer_checked": false, "findings": [{check, ok,
/// detail}], "notes": [string]}`.
///
/// `issuer_checked` is always `false` here: a pass shows the signed
/// records are unaltered, not who signed them. Use
/// [`verify_pack_json_trusted`] to check the issuer. `notes` lists the
/// limits of the result and must be shown beside the verdict.
///
/// A format v1 audit export is not verified. It comes back with
/// `passed: false`, an `unsupported_format` field, and one finding that
/// explains what the file is.
#[wasm_bindgen]
pub fn verify_pack_json(jsonl: &str) -> String {
    run(jsonl, None)
}

/// Verify a pack and require every key it verifies under to be one of
/// the trusted keys in `trusted_keys_json`
/// (`{"keys":[{"key_id": ..., "public_key_hex": ...}]}`), which the page
/// must obtain somewhere other than the pack. Same report shape as
/// [`verify_pack_json`], with `issuer_checked: true` and a `key_trust`
/// finding. Unreadable trusted keys come back as a failed `key_trust`
/// finding, never as an unchecked pass.
#[wasm_bindgen]
pub fn verify_pack_json_trusted(jsonl: &str, trusted_keys_json: &str) -> String {
    match TrustedKeys::from_json(trusted_keys_json) {
        Ok(trusted) => run(jsonl, Some(&trusted)),
        Err(why) => serde_json::json!({
            "passed": false,
            "issuer_checked": false,
            "findings": [{
                "check": crate::verify::KEY_TRUST_CHECK,
                "ok": false,
                "detail": why,
            }],
            "notes": [],
        })
        .to_string(),
    }
}

fn run(jsonl: &str, trusted: Option<&TrustedKeys>) -> String {
    if !is_chain_pack(jsonl) && is_legacy_export(jsonl) {
        return serde_json::json!({
            "passed": false,
            "issuer_checked": false,
            "unsupported_format": LEGACY_EXPORT_PROFILE,
            "findings": [{
                "check": "format",
                "ok": false,
                "detail": LEGACY_EXPORT_NOTICE,
            }],
            "notes": [],
        })
        .to_string();
    }
    let report: Report = match (is_chain_pack(jsonl), trusted) {
        (true, Some(keys)) => verify_chain_trusted(jsonl, keys),
        (true, None) => verify_chain(jsonl),
        (false, Some(keys)) => verify_trusted(jsonl, keys),
        (false, None) => verify(jsonl),
    };
    serde_json::json!({
        "passed": report.passed(),
        "issuer_checked": report.issuer_checked(),
        "findings": report.findings,
        "notes": report.notes,
    })
    .to_string()
}
