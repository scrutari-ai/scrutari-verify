//! `scrutari-verify` — the offline verification engine for Scrutari
//! audit-export packs (format v2).
//!
//! An auditor takes a tenant's exported `.jsonl` pack to an air-gapped machine
//! and runs the CLI; it checks, with no network and no Scrutari services, that
//! the pack is not cut short (the closing manifest is present and its counts
//! match), unaltered (every row hashes to its recorded hash), bound to its
//! tenant (every signed row names the tenant in the header), included (every
//! row sits under a signed anchor, by full Merkle recompute on the tenant's
//! sovereign chain or by inclusion proof on the shared fleet chain), signed
//! (each row and anchor under the public key the pack declares), and
//! continuous (per-chain prev-links plus the genesis-handoff seam between the
//! two windows).
//!
//! Two limits are part of every result. First, the keys come from the pack,
//! so a pass alone does not say who signed it: use
//! [`verify::verify_trusted`] with keys obtained elsewhere to check the
//! issuer. Second, the manifest is not signed and fleet rows are proven one
//! by one, so a pack cannot show that records were left out of it. Each
//! [`verify::Report`] carries these limits in `notes`.
//!
//! All cryptography lives in [`crypto`]: Ed25519 and ECDSA P-256 verification,
//! SHA-256, and RFC 6962-style Merkle tree operations, implemented over
//! aws-lc-rs — the same backend and the same math the signing side used.
//! The pack wire format (see [`pack`] and the README) is specified precisely
//! enough that a third party can reimplement this verifier independently; this
//! crate is a reference, not the only possible implementation.

#[cfg(not(target_arch = "wasm32"))]
pub mod bundle;
pub mod canonical;
pub mod chain;
pub mod crypto;
pub mod hexutil;
pub mod legacy_export;
pub mod pack;
pub mod verify;
#[cfg(feature = "wasm")]
pub mod wasm;
