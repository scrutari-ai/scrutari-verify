# scrutari-verify

Offline verifier for Scrutari audit-export packs (format v2).

Scrutari customers can export their AI audit trail as a signed, Merkle-anchored
evidence pack (a single `.jsonl` file). This tool checks, on an air-gapped
machine with no network and no Scrutari services, that the rows in the pack
are unaltered, included under signed anchors, and signed by the declared
keys. Given the issuer's public keys from a source other than the pack, it
also checks who signed it.

The verifier is open source so you can read every check it performs, build it
yourself, and run it without trusting Scrutari's binaries or infrastructure.

## CBOM Report bundles

Run `scrutari-verify --bundle report.zip --report-key report-key.hex` on an
offline machine. Obtain `report-key.hex` from Scrutari through a separately
trusted channel. Do not use a key copied from the bundle itself. A valid
bundle contains exactly `cbom.json`, `report.pdf`, and `manifest.json`.
Publish the production key at `https://scrutari.ai/pci/report-key.hex` after
provisioning it. That URL is a planned publication point, not a bundled key.

The manifest has profile `scrutari-cbom-report/v1`, customer name, report date
in `YYYY-MM-DD` form, signer key ID, SHA-256 hashes of both files, algorithm
`ed25519`, and a hex signature. The signer serializes the first six fields in
that order as compact JSON, with file names sorted, hashes those bytes with
SHA-256, then signs the 32-byte hash with Ed25519. The signer key ID is the
lowercase hex encoding of the first eight bytes of SHA-256 of the raw public
key. This matches the existing audit signing pattern.

The verifier checks the exact ZIP member list, both file hashes, key ID, and
signature. Exit 0 means PASS, exit 1 means FAIL, and exit 2 means the input
or trusted key file could not be read. PASS proves the issued files match
what the signing key signed. It does not prove scope completeness, customer
attestations, or PCI DSS compliance.

## What a PASS proves

Given only an export pack, `scrutari-verify` establishes:

1. **The file was not cut short.** The terminal manifest is present and its
   record counts match what the pack contains. The manifest is not signed, so
   this catches an interrupted download or a truncated file, not deliberate
   removal (see "What a PASS does not prove").
2. **Integrity.** No exported row was altered: every row's `payload_hash`
   equals `SHA-256(payload)` recomputed from the row's canonical bytes.
3. **Tenant binding.** Every row's signed payload names the same tenant as
   the pack header, so rows signed for one tenant cannot be relabelled as
   another's.
4. **Inclusion.** Every row sits under a signed anchor: by full Merkle root
   recomputation on the tenant's own (sovereign) chain, or by a Merkle
   inclusion proof against the shared fleet chain.
5. **Signature validity.** Each signed row and each anchor verifies under the
   public key the pack declares, with an explicit `key_origin` (`fleet`,
   `customer`, or `managed`) telling you who controls that key.
6. **Continuity.** Within each chain, anchors link back to their predecessor
   (`prev_anchor_id` and `prev_root`), and the genesis-handoff seam between the
   fleet window and the sovereign window has no gap and no double-coverage.

With `--trusted-keys` it also establishes:

7. **Issuer.** Every key a row or anchor verifies under matches, on key id
   and public key together, a key you obtained somewhere other than the pack.
   Without this option the verdict line says `issuer not checked`.

## What a PASS does not prove

Be precise about the trust boundary:

* It proves integrity, inclusion, and signature validity of the exported pack
  against the public keys embedded in the export (and printed in the report).
  It does **not** prove the completeness of what Scrutari chose to log in the
  first place. If an event was never written to the audit trail, no export can
  surface it. Anchoring makes after-the-fact deletion and alteration of logged
  rows detectable; it cannot conjure rows that were never logged.
* The public keys come from the pack itself. Anyone can write a pack and the
  keys to match, and without `--trusted-keys` such a pack passes. To rule that
  out, pass the issuer's public keys from a source other than the pack (see
  "Checking who signed the pack"). For a `customer`-origin key, the signing
  key is in your HSM and Scrutari could not have forged those anchors at all.
* It does not prove the pack holds every record of the period. The header
  and manifest are not signed, and rows on the shared fleet chain are each
  proven included one by one. A pack with fleet rows left out, or with the
  records at the start or end of the period left out, still passes. A row
  removed from a sovereign chain is detected, because the anchor root no
  longer recomputes.
* Verification covers the AI audit rows and anchors. Admin audit records in
  the pack are counted but not cryptographically verified in format v2.
* An ML-DSA-87 anchor passing proves exactly what an Ed25519 or ES256 anchor
  passing proves: the signature verifies under the declared key. It does not
  make the whole pack "post-quantum": per-row signatures stay Ed25519 in
  every posture, and a PASS is not a certification of the deployment's
  CNSA 2.0 compliance, only of the signatures actually in the pack.

## Install

All install paths need a Rust toolchain (1.93 or newer) and a C compiler for
the aws-lc-rs crypto backend.

From crates.io (the simplest path, and a second independent install channel
with its own supply-chain provenance):

```
cargo install scrutari-verify
```

From source:

```
git clone https://github.com/scrutari-ai/scrutari-verify
cd scrutari-verify
cargo install --path .
```

Prebuilt binaries for Linux (x86_64), macOS (Apple Silicon), and Windows
(x86_64) are attached to each tagged GitHub release, together with a
`SHA-256SUMS` file. Verify the checksum before running a prebuilt binary (see
"Verifying a release" below), or build from source; the build is small and has
five direct dependencies (`aws-lc-rs`, `fips204`, `serde`, `serde_json`,
`clap`).

### Verifying a release

Each release attaches, next to the binaries:

* `SHA-256SUMS`: checksums of every archive.
* `SHA-256SUMS.sig` and `SHA-256SUMS.pem`: a keyless Sigstore signature over
  the checksums file, made by the release workflow with cosign. The
  certificate binds the signature to this repository's GitHub Actions
  identity; there is no long-lived signing key anywhere.
* `scrutari-verify-<tag>.intoto.jsonl`: SLSA build provenance over all
  artifacts, produced by the slsa-github-generator generic generator.

First verify the signature on the checksums file with
[cosign](https://github.com/sigstore/cosign):

```
cosign verify-blob \
  --certificate SHA-256SUMS.pem \
  --signature SHA-256SUMS.sig \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp '^https://github.com/scrutari-ai/scrutari-verify/\.github/workflows/release\.yml@refs/tags/v' \
  SHA-256SUMS
```

Then check the binary you downloaded against the now-trusted checksums:

```
sha256sum -c SHA-256SUMS --ignore-missing
```

Optionally, verify the build provenance with
[slsa-verifier](https://github.com/slsa-framework/slsa-verifier), replacing
the tag and archive name with the ones you downloaded:

```
slsa-verifier verify-artifact \
  --provenance-path scrutari-verify-v1.0.0.intoto.jsonl \
  --source-uri github.com/scrutari-ai/scrutari-verify \
  --source-tag v1.0.0 \
  scrutari-verify-v1.0.0-x86_64-unknown-linux-gnu.tar.gz
```

A PASS on all three means the artifact you hold is byte-identical to what
this repository's release workflow built from the tagged commit.

## Try it in sixty seconds

A fully synthetic sample pack ships in [`sample/`](sample/) for the
fictional tenant `demo-clinic` (also served at
https://scrutari.ai/demo-evidence-pack.jsonl). It contains no real
data: `examples/make_demo_pack.rs` generates it from throwaway keys,
and doubles as documentation of how a pack is built.

```
cargo install scrutari-verify
curl -LO https://scrutari.ai/demo-evidence-pack.jsonl
scrutari-verify --pack demo-evidence-pack.jsonl
```

Expected: every check passes and the run ends with a green PASS
verdict (`RESULT: PASS (15/15 checks passed; ...)` when piped).
Then flip one byte anywhere in the file and run it again.

## Usage

```
scrutari-verify --pack export.jsonl          # human-readable report
scrutari-verify --pack export.jsonl --json   # machine-readable report
cat export.jsonl | scrutari-verify           # reads stdin when --pack omitted
scrutari-verify --pack export.jsonl --trusted-keys keys.json
```

Exit codes: `0` means PASS, `1` means verification failed, `2` means the pack
could not be read, the report could not be serialized, or the file is a
format this tool does not verify.

### Checking who signed the pack

Since v1.6.0. The same release added the `tenant_binding` check, the
`NOTE:` lines, and the verdict wording shown below.

A pack carries the public keys its signatures verify under. Checked against
those keys alone, a PASS shows the signed records are unaltered. It does not
show who signed them. To check the issuer, put the public keys you trust in a
JSON file and pass it with `--trusted-keys`:

```json
{ "keys": [
  { "key_id": "0123456789abcdef", "public_key_hex": "..." },
  { "key_id": "fedcba9876543210", "public_key_hex": "04..." }
] }
```

The file has the same shape as a pack's `signing_keys` record; other fields
are ignored. Get the keys from a source other than the pack you are checking:
the issuer, your contract documentation, or your own HSM for customer-held
keys. Keys copied out of the pack under test prove nothing.

With this option the report gains a `key_trust` check. Every key a row or
anchor verifies under must match a trusted key on key id and public key
together. If one does not, the check fails and the exit code is `1`. The
option applies to Merkle v2 packs and chain/v1 packs. A file that cannot be
read, or that lists no keys, is an error (exit `2`), never an unchecked pass.

The verdict line always says which case you are in:

```
RESULT: PASS (16/16 checks passed; the signed records are unaltered and were signed by keys you trust)
RESULT: PASS (15/15 checks passed; the signed records are unaltered under the keys inside this pack; issuer not checked)
```

`NOTE:` lines under the verdict state the limits of the result. With `--json`
the same information is in `issuer_checked` (boolean) and `notes` (strings),
next to `passed` and `findings`.

### Format v1 audit exports

An older export layout (`"format_version": 1` in its closing manifest) has no
header, no public keys and no anchor reference per row, so it cannot be
verified offline. Since v1.5.0 the tool says so, checks nothing, and exits
`2`. Earlier versions ran the v2 checks over it and reported a failed
verification:

```
scrutari-verify: not verified (audit-export/v1)
This file is a format v1 audit export. It has no header, no public keys and no anchor reference per row, so it cannot be verified offline, and nothing in it was checked. Export the same tenant as a format v2 compliance pack and verify that file.
```

With `--json` the output is `{"passed": false, "unsupported_format":
"audit-export/v1", "detail": "..."}`. This is not a failed verification: the
file may be intact, but it carries nothing to check it against.

Example output against the bundled sample pack (plain form, as piped):

```
Scrutari audit-export verification (profile: merkle/v2)
====================================================
[PASS] structure.parse              all lines parsed
[PASS] structure.header             v2 header, tenant demo-clinic
[PASS] structure.manifest_terminal  terminal manifest present (pack not truncated)
[PASS] structure.counts             manifest counts {audit:0, ai_audit:5, ai_signed:5, anchors:2} vs actual {audit:0, ai_audit:5, ai_signed:5, anchors:2}
[PASS] structure.identity           header tenant demo-clinic / manifest tenant demo-clinic (v2)
[PASS] signing_keys                 3 key(s) well-formed
[PASS] row_integrity                5 row(s) hash-match their payload
[PASS] tenant_binding               all 5 row payload(s) name tenant demo-clinic
[PASS] row_signature                5 signed row(s) verified
[PASS] anchor_signature             2 anchor signature(s) verified
[PASS] sovereign_recompute          1 sovereign anchor root(s) recomputed
[PASS] fleet_inclusion              3 pre-sovereign row(s) proven included
[PASS] chain_continuity             all chains link cleanly
[PASS] genesis_seam                 seam clean at cursor 5
[PASS] coverage                     all 5 row(s) covered by a present anchor
----------------------------------------------------
RESULT: PASS (15/15 checks passed; the signed records are unaltered under the keys inside this pack; issuer not checked)
NOTE: Issuer not checked: signatures were verified under the public keys inside the pack. Supply trusted keys to confirm who signed it.
NOTE: Whole period not proven: the closing manifest is not signed, so this result covers the records in the file. It cannot show that records from the start or end of the period were left out.
NOTE: Rows on the shared fleet chain are each proven included. A pack cannot show whether other rows under the same anchors were left out.
```

On any failed check the matching line reads `[FAIL]` (a red `✗` in a
terminal) with the offending row or anchor ids, the verdict line reads
`RESULT: FAIL` with the failing count, and the exit code is 1. In an
interactive terminal the same report renders with color, check marks,
and a PASS or FAIL badge; piped output, a non-empty `NO_COLOR`, or
`TERM=dumb` keep it plain.

## Chain packs (v1.1)

Since v1.1.0 the same binary also verifies **chain/v1 packs** — exports
of hash-chained audit tables and their signed chain-head anchors (the
gateway's control-plane audit log). The pack header's `profile` field
selects the engine automatically; there is nothing to configure. A PASS
proves the exported rows link hash-to-hash without a break, every
anchor's signature verifies over its pinned canonical payload, and the
anchors themselves chain to one another — so rewriting any anchored row
would require re-signing history with the anchor key.

Also since v1.1.0: running `scrutari-verify` with no pack argument on a
terminal prints help instead of waiting silently on stdin.

Since v1.2.0 the crate also carries a pure-Rust verify backend
(`--no-default-features --features wasm`) that compiles to
WebAssembly; [scrutari.ai/verify](https://scrutari.ai/verify) runs it
entirely in the browser. The full test suite passes on both backends,
so a browser PASS and a CLI PASS are the same math.

## Pack format v2

A pack is JSONL: one JSON object per line, one tenant and one time window per
pack. Each line carries a `"record"` discriminator. Record order is
streaming-friendly (keys appear before the anchors that need them):

| record | meaning |
| --- | --- |
| `header` | `format_version: 2`, `tenant_id`, export window |
| `signing_keys` | every public key the verifier needs (public material only, never private keys) |
| `audit` | admin audit-log rows (counted, not crypto-verified in v2) |
| `ai_audit` | per-inference rows; pre-sovereign rows carry an `inclusion_proof` |
| `anchor` | chain-labelled Merkle anchors with signatures |
| `manifest` | terminal record; its presence proves the pack was not truncated |

Unknown record kinds are ignored, so an older verifier still checks everything
it understands in a newer pack.

### Two chains and the genesis handoff

A tenant's history can span two chains:

* **Fleet chain** (`chain: "fleet"`): before a tenant moves to their own
  signing key, their rows are batched into anchors shared with other tenants.
  Recomputing such a root would require other tenants' data, so each of the
  tenant's rows instead carries a **Merkle inclusion proof**: the sibling-hash
  path from the row's leaf up to the signed root. The path is a list of opaque
  32-byte hashes and reveals nothing about any other tenant's rows.
* **Sovereign chain** (`chain: "tenant:<id>"`): after the handoff, the
  tenant's rows live in their own chain. Each anchor's root covers only their
  rows, all of which are in the pack, so the verifier recomputes the entire
  root from scratch.

The manifest's `genesis_handoff` records the row-id cursor at which the tenant
became sovereign. The verifier asserts that every row at or below the cursor
is proven by fleet inclusion, every row above it is proven by sovereign
recompute, and the sovereign chain starts exactly one row past the cursor, so
the seam has no gap and no double-coverage.

### Key records

```json
{ "record": "signing_keys", "keys": [
  { "key_id": "0123456789abcdef", "sig_alg": "ed25519", "usage": "row",
    "key_origin": "fleet", "public_key_hex": "..." },
  { "key_id": "fedcba9876543210", "sig_alg": "ES256", "usage": "anchor",
    "key_origin": "managed", "public_key_hex": "04..." }
] }
```

Rows are signed with Ed25519 over the row's SHA-256 payload hash. Anchors are
signed with Ed25519, ES256 (ECDSA P-256 with SHA-256, raw 64-byte r||s
signatures), or ML-DSA-87 (FIPS 204, the post-quantum scheme Scrutari's
CNSA 2.0 posture uses for anchors; raw FIPS 204 encodings, a 2592-byte public
key and a 4627-byte signature, with an empty context string) over the SHA-256
of a canonical JSON projection of the anchor:
`{"v":1,"from_id":...,"to_id":...,"row_count":...,"merkle_root":"...",
"prev_anchor_id":...,"prev_root":...}` with exactly that field order and
`null` for absent links. The signed message is the same 32-byte payload hash
for all three schemes, so a posture change swaps only the algorithm, never
the signed content; each anchor's `sig_alg` says which scheme produced it,
and a single pack can mix them across a posture change. The verifier rebuilds
those bytes and checks the signature; any drift in the canonical form, and
any `sig_alg` this verifier does not implement, fails the check by design.

### Merkle tree shape

Trees are binary Merkle trees in the style of RFC 6962 (Certificate
Transparency): leaves are hashed as `SHA-256(0x00 || leaf)`, internal nodes as
`SHA-256(0x01 || left || right)`, and a lone trailing node at any level is
promoted unchanged. Leaf order is `(created_at, id)`. The domain-separation
tags prevent an internal node from being presented as a leaf.

## Threat model

Covered (a tampered pack fails verification):

* Altering any exported row's payload, even by one byte.
* Forging a row or anchor signature without the private key.
* Deleting, inserting, or reordering rows under a sovereign anchor (the
  root no longer recomputes), and inserting a row under a fleet anchor
  without a valid inclusion proof.
* Relabelling a pack as another tenant's (the signed rows name their tenant).
* With `--trusted-keys`: a pack signed by anyone other than the holders of
  the keys you supplied.
* Substituting a different Merkle root or a corrupted inclusion path.
* Truncating the pack or splicing anchors across the chain (broken
  prev-links, broken handoff seam, miscounted manifest).

Not covered:

* Events that were never logged (see "What a PASS does not prove").
* A forged pack verified against its own forged keys, when you run without
  `--trusted-keys`. Supply the issuer's keys.
* Records left out of a pack: fleet rows omitted one by one, or the records
  at the start or end of the period. The header and manifest are not signed,
  so nothing in a pack fixes how many records the period held.
* Compromise of the signing keys themselves before the rows were signed. For
  `customer`-origin keys that risk sits in your HSM, not with Scrutari.
* The semantic truth of payload contents. The verifier proves the bytes are
  what was signed, not that the model's recorded behavior was correct.

The verifier itself never needs or handles private key material, performs no
network I/O, and treats every malformed input as a failed finding rather than
a crash.

## Why open source

An audit trail you can only check with the vendor's closed tool is not really
verifiable: you would be trusting the same party the audit is supposed to hold
accountable. Publishing the verifier removes Scrutari from your trust path.
You can read each check, build the binary yourself, run it in an air-gapped
enclave, and, because the wire format is documented above, reimplement the
whole verifier independently and get the same answer. This implementation is a
reference, not the only possible one.

## License

Apache-2.0. See [LICENSE](LICENSE).
