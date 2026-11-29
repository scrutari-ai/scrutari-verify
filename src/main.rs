//! Thin CLI over the `scrutari_verify` engine.
//!
//! ```text
//! scrutari-verify --pack export.jsonl        # human report, exit 0 = PASS
//! scrutari-verify --pack export.jsonl --json # machine-readable report
//! scrutari-verify --pack export.jsonl --trusted-keys keys.json
//! cat export.jsonl | scrutari-verify         # reads stdin when --pack omitted
//! ```
//!
//! Without `--trusted-keys`, signatures are checked under the public keys
//! inside the pack: a PASS shows the signed records are unaltered, not who
//! signed them. With it, every key the pack verifies under must be one of
//! the keys in that file, or the `key_trust` check fails.
//!
//! Exit codes: 0 = PASS, 1 = verification FAILED, 2 = could not read /
//! serialize, or the file is a format this tool does not verify (a format
//! v1 audit export).
//!
//! Human output is colorized only when stdout is an interactive terminal;
//! piped output, `NO_COLOR` set to a non-empty value, or `TERM=dumb` all
//! give plain text, so CI logs and shell pipelines stay stable. `--json`
//! output is never colorized.

use std::io::IsTerminal;
use std::io::Read;
use std::path::Path;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;
use serde::Serialize;

use scrutari_verify::bundle::verify_bundle;
use scrutari_verify::chain::{is_chain_pack, verify_chain, verify_chain_trusted};
use scrutari_verify::legacy_export::{
    LEGACY_EXPORT_NOTICE, LEGACY_EXPORT_PROFILE, is_legacy_export,
};
use scrutari_verify::verify::{Finding, Report, TrustedKeys, verify, verify_trusted};

#[derive(Parser)]
#[command(
    name = "scrutari-verify",
    about = "Offline verifier for Scrutari audit-export packs and CBOM Report bundles.",
    version
)]
struct Cli {
    /// Path to the JSONL export pack. Reads stdin when omitted or set to '-'.
    #[arg(long, short, conflicts_with = "bundle")]
    pack: Option<PathBuf>,
    #[arg(long, conflicts_with = "pack", requires = "report_key")]
    bundle: Option<PathBuf>,
    #[arg(long, requires = "bundle")]
    report_key: Option<PathBuf>,
    /// JSON file of public keys you trust, obtained somewhere other than
    /// the pack: {"keys":[{"key_id":"...","public_key_hex":"..."}]}.
    /// Every key the pack verifies under must be one of them.
    #[arg(long, conflicts_with = "bundle")]
    trusted_keys: Option<PathBuf>,
    /// Emit a machine-readable JSON report instead of human-readable text.
    #[arg(long)]
    json: bool,
}

#[derive(Serialize)]
struct JsonReport<'a> {
    passed: bool,
    /// Whether the signing keys were compared with keys the caller
    /// trusts. `false` means a pass shows unaltered records only.
    issuer_checked: bool,
    findings: &'a [Finding],
    notes: &'a [String],
}

/// `--json` output for a file this tool does not verify. `passed` is
/// present and false so a consumer that reads only that field cannot
/// mistake the file for verified evidence.
#[derive(Serialize)]
struct UnsupportedFormat {
    passed: bool,
    unsupported_format: &'static str,
    detail: &'static str,
}

fn main() -> ExitCode {
    let cli = Cli::parse();

    // No pack argument AND stdin is a terminal: nothing is coming.
    // Without this check the process blocks silently on a TTY read —
    // an operator typing `scrutari-verify` to see what it does gets a
    // hang instead of help. Piped stdin still works exactly as
    // documented.
    if cli.pack.is_none() && cli.bundle.is_none() && std::io::stdin().is_terminal() {
        use clap::CommandFactory;
        let _ = Cli::command().print_help();
        eprintln!();
        eprintln!("scrutari-verify: pass --pack <file>, or pipe a pack on stdin.");
        return ExitCode::from(2);
    }

    let trusted: Option<TrustedKeys> = match &cli.trusted_keys {
        None => None,
        Some(path) => {
            let parsed = std::fs::read_to_string(path)
                .map_err(|e| e.to_string())
                .and_then(|text| TrustedKeys::from_json(&text));
            match parsed {
                Ok(keys) => Some(keys),
                Err(why) => {
                    eprintln!("scrutari-verify: cannot read trusted keys: {why}");
                    return ExitCode::from(2);
                }
            }
        }
    };

    let is_bundle = cli.bundle.is_some();
    let (report, profile): (Report, &str) = if let Some(bundle) = &cli.bundle {
        let bytes = match std::fs::read(bundle) {
            Ok(bytes) => bytes,
            Err(why) => {
                eprintln!("scrutari-verify: cannot read bundle: {why}");
                return ExitCode::from(2);
            }
        };
        let Some(report_key_path) = &cli.report_key else {
            eprintln!("scrutari-verify: --report-key is required with --bundle");
            return ExitCode::from(2);
        };
        let report_key = match std::fs::read_to_string(report_key_path) {
            Ok(key) => key,
            Err(why) => {
                eprintln!("scrutari-verify: cannot read report key: {why}");
                return ExitCode::from(2);
            }
        };
        (
            verify_bundle(&bytes, &report_key),
            "scrutari-cbom-report/v1",
        )
    } else {
        let input = match read_input(cli.pack.as_deref()) {
            Ok(text) => text,
            Err(why) => {
                eprintln!("scrutari-verify: cannot read pack: {why}");
                return ExitCode::from(2);
            }
        };
        if is_chain_pack(&input) {
            let report = match &trusted {
                Some(keys) => verify_chain_trusted(&input, keys),
                None => verify_chain(&input),
            };
            (report, "chain/v1")
        } else if is_legacy_export(&input) {
            return report_legacy_export(cli.json);
        } else {
            let report = match &trusted {
                Some(keys) => verify_trusted(&input, keys),
                None => verify(&input),
            };
            (report, "merkle/v2")
        }
    };
    let passed = report.passed();
    // A bundle is always checked against the report key the caller
    // passed, so its issuer is checked by construction.
    let issuer_checked = is_bundle || report.issuer_checked();

    if cli.json {
        let view = JsonReport {
            passed,
            issuer_checked,
            findings: &report.findings,
            notes: &report.notes,
        };
        match serde_json::to_string_pretty(&view) {
            Ok(text) => println!("{text}"),
            Err(why) => {
                eprintln!("scrutari-verify: report serialize failed: {why}");
                return ExitCode::from(2);
            }
        }
    } else {
        print_human(&report, passed, profile, issuer_checked);
    }

    if passed {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

/// Say what a format v1 export is and stop. Not a failed verification:
/// nothing was checked, so the exit code is 2 and no verdict is printed.
fn report_legacy_export(json: bool) -> ExitCode {
    if json {
        let view = UnsupportedFormat {
            passed: false,
            unsupported_format: LEGACY_EXPORT_PROFILE,
            detail: LEGACY_EXPORT_NOTICE,
        };
        match serde_json::to_string_pretty(&view) {
            Ok(text) => println!("{text}"),
            Err(why) => eprintln!("scrutari-verify: report serialize failed: {why}"),
        }
    } else {
        eprintln!("scrutari-verify: not verified ({LEGACY_EXPORT_PROFILE})");
        eprintln!("{LEGACY_EXPORT_NOTICE}");
    }
    ExitCode::from(2)
}

fn read_input(path: Option<&Path>) -> Result<String, String> {
    match path {
        None => read_stdin(),
        Some(p) if p.as_os_str() == "-" => read_stdin(),
        Some(p) => std::fs::read_to_string(p).map_err(|e| e.to_string()),
    }
}

fn read_stdin() -> Result<String, String> {
    let mut buf = String::new();
    std::io::stdin()
        .read_to_string(&mut buf)
        .map_err(|e| e.to_string())?;
    Ok(buf)
}

// ── Human report rendering ──────────────────────────────────────────
//
// Hand-rolled ANSI on purpose: this binary is the thing auditors are
// asked to trust, so its output path stays dependency-free and short
// enough to read in one sitting. 16-color SGR codes only, nothing a
// terminal from this century cannot render.

const RESET: &str = "\x1b[0m";
const BOLD: &str = "\x1b[1m";
const DIM: &str = "\x1b[2m";
const GREEN: &str = "\x1b[32m";
const RED: &str = "\x1b[31m";
/// Bold bright-white on green, for the PASS verdict badge.
const BADGE_PASS: &str = "\x1b[1;97;42m";
/// Bold bright-white on red, for the FAIL verdict badge.
const BADGE_FAIL: &str = "\x1b[1;97;41m";

/// Column width for check names; fits the widest one,
/// `structure.manifest_terminal` (27 chars), across both engines.
const CHECK_COL: usize = 28;

/// Color is opt-out, never forced: an interactive stdout gets it, and
/// `NO_COLOR` (non-empty) or `TERM=dumb` turns it back off. Anything
/// piped or redirected is plain bytes.
fn use_color() -> bool {
    if std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty()) {
        return false;
    }
    if std::env::var_os("TERM").is_some_and(|t| t == "dumb") {
        return false;
    }
    std::io::stdout().is_terminal()
}

/// What a PASS means, in one clause. The two cases must never read the
/// same: without trusted keys a pass says nothing about who signed.
fn pass_meaning(profile: &str, issuer_checked: bool) -> &'static str {
    if profile == "scrutari-cbom-report/v1" {
        "the bundle is unaltered and was signed by the report key you supplied"
    } else if issuer_checked {
        "the signed records are unaltered and were signed by keys you trust"
    } else {
        "the signed records are unaltered under the keys inside this pack; issuer not checked"
    }
}

fn print_human(report: &Report, passed: bool, profile: &str, issuer_checked: bool) {
    let total = report.findings.len();
    let ok = report.findings.iter().filter(|f| f.ok).count();
    let meaning = pass_meaning(profile, issuer_checked);
    if use_color() {
        print_pretty(report, passed, meaning, profile, ok, total);
    } else {
        print_plain(report, passed, meaning, profile, ok, total);
    }
}

/// Colorized report for interactive terminals.
fn print_pretty(
    report: &Report,
    passed: bool,
    meaning: &str,
    profile: &str,
    ok: usize,
    total: usize,
) {
    let label = if profile == "scrutari-cbom-report/v1" {
        "offline verification of a Scrutari report bundle"
    } else {
        "offline verification of a Scrutari audit pack"
    };
    println!("{BOLD}scrutari-verify{RESET} {DIM}{label}{RESET}");
    println!("{DIM}pack profile: {profile}{RESET}");
    println!();
    for f in &report.findings {
        if f.ok {
            println!(
                "  {GREEN}\u{2713}{RESET} {:<CHECK_COL$} {DIM}{}{RESET}",
                f.check, f.detail
            );
        } else {
            println!(
                "  {RED}\u{2717} {BOLD}{:<CHECK_COL$}{RESET} {RED}{}{RESET}",
                f.check, f.detail
            );
        }
    }
    println!();
    if passed {
        println!(" {BADGE_PASS} PASS {RESET} {GREEN}{ok}/{total} checks passed:{RESET} {meaning}.");
    } else if total == 0 {
        println!(
            " {BADGE_FAIL} FAIL {RESET} {RED}{BOLD}No checks ran; the input is not a readable pack.{RESET}"
        );
    } else {
        println!(
            " {BADGE_FAIL} FAIL {RESET} {RED}{BOLD}{failed} of {total} checks failed.{RESET} Do not rely on this pack as evidence; the failed checks above say why.",
            failed = total - ok
        );
    }
    for note in &report.notes {
        println!(" {DIM}note: {note}{RESET}");
    }
}

/// Plain report for pipes, CI, `NO_COLOR`, and dumb terminals. Keeps the
/// original greppable shape: `[PASS]`/`[FAIL]` per check, `RESULT:` verdict.
fn print_plain(
    report: &Report,
    passed: bool,
    meaning: &str,
    profile: &str,
    ok: usize,
    total: usize,
) {
    let label = if profile == "scrutari-cbom-report/v1" {
        "Scrutari report bundle verification"
    } else {
        "Scrutari audit-export verification"
    };
    println!("{label} (profile: {profile})");
    println!("====================================================");
    for f in &report.findings {
        let mark = if f.ok { "PASS" } else { "FAIL" };
        println!("[{mark}] {:<CHECK_COL$} {}", f.check, f.detail);
    }
    println!("----------------------------------------------------");
    if passed {
        println!("RESULT: PASS ({ok}/{total} checks passed; {meaning})");
    } else if total == 0 {
        println!("RESULT: FAIL (no checks ran; the input is not a readable pack)");
    } else {
        println!(
            "RESULT: FAIL ({failed} of {total} checks failed, see above)",
            failed = total - ok
        );
    }
    for note in &report.notes {
        println!("NOTE: {note}");
    }
}
